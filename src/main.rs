use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::json;

use corona::cloudflare::Cloudflare;
use corona::config::{Config, next_delay};
use corona::crypto::{cert_status, needs_issuance, prune_mismatched_caddy_certs};
use corona::error::{LOG_FIELD_MAX, LOG_LINE_MAX, sanitize_log};
use corona::http::UreqHttp;
use corona::{ensure_with, reload_caddy};

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "status".to_string());
    let cfg = match Config::from_system_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("corona: {e}");
            return ExitCode::from(1);
        }
    };

    if cmd != "status" && cfg.hosts.is_empty() {
        eprintln!("corona: no hostnames (EDGE_UI_HOST / EDGE_API_HOST / ACME_HOSTS)");
        return ExitCode::from(1);
    }

    match cmd.as_str() {
        "status" => {
            let st = match cert_status(Path::new(&cfg.acme_cert_dir), Path::new(&cfg.acme_state_dir)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("corona: {e}");
                    return ExitCode::from(1);
                }
            };
            let mut val = serde_json::to_value(&st).unwrap_or_else(|_| json!({"present": false}));
            if let Some(obj) = val.as_object_mut() {
                if !st.present {
                    obj.insert("not_after".into(), serde_json::Value::Null);
                }
                obj.insert(
                    "needs".into(),
                    if cfg.hosts.is_empty() {
                        serde_json::Value::Null
                    } else {
                        json!(needs_issuance(&st, &cfg.hosts, cfg.acme_renew_days, cfg.acme_key_type))
                    },
                );
            }
            if let Ok(line) = serde_json::to_string(&val) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        "prune-caddy-certs" => {
            let pruned = prune_mismatched_caddy_certs(&cfg.hosts, cfg.acme_key_type, Path::new(&cfg.caddy_data_dir));
            for h in pruned {
                println!("corona: pruned mismatched Caddy cert for {}", sanitize_log(&h, LOG_FIELD_MAX));
            }
            ExitCode::SUCCESS
        }
        "preflight" => {
            let Ok(http) = UreqHttp::new(&cfg.acme_ca_bundle) else {
                eprintln!("corona: failed to initialize TLS client");
                return ExitCode::from(1);
            };
            let cf = Cloudflare::new(&http, &cfg.cloudflare_api_token, &cfg.cloudflare_api, &cfg.cloudflare_zone_id);
            match cf.preflight(&cfg.hosts) {
                Ok(lines) => {
                    for line in lines {
                        println!("{}", sanitize_log(&line, LOG_LINE_MAX));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("corona: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ensure" => {
            let http = match UreqHttp::new(&cfg.acme_ca_bundle) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("corona: {e}");
                    return ExitCode::from(1);
                }
            };
            match ensure_with(&http, &std::thread::sleep, &cfg) {
                Ok(_) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            }
        }
        "loop" => {
            let http = match UreqHttp::new(&cfg.acme_ca_bundle) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("corona: {e}");
                    return ExitCode::from(1);
                }
            };
            let mut delay = 0u64;
            loop {
                match ensure_with(&http, &std::thread::sleep, &cfg) {
                    Ok(issued) => {
                        if issued {
                            reload_caddy();
                        }
                        delay = cfg.acme_check_interval_secs;
                    }
                    Err(e) => {
                        delay = next_delay(
                            delay,
                            e.is_validation_failed(),
                            cfg.acme_retry_min_secs,
                            cfg.acme_retry_max_secs,
                            cfg.acme_retry_floor_validation_secs,
                        );
                        println!("corona: next attempt in {delay}s");
                    }
                }
                std::thread::sleep(Duration::from_secs(delay));
            }
        }
        _ => {
            eprintln!("usage: corona <ensure|loop|preflight|status|prune-caddy-certs>");
            ExitCode::from(2)
        }
    }
}
