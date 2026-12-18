pub mod acme;
pub mod cloudflare;
pub mod config;
pub mod crypto;
pub mod doh;
pub mod error;
pub mod http;

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::json;

use crate::acme::Acme;
use crate::cloudflare::Cloudflare;
use crate::config::Config;
use crate::crypto::{
    EcKey, cert_status, load_or_create_key, needs_issuance, record_issued, write_pair, write_placeholder,
};
use crate::doh::wait_propagation;
use crate::error::{CoronaError, LOG_FIELD_MAX, LOG_LINE_MAX, sanitize_log};
use crate::http::HttpClient;

fn order_once<H: HttpClient, S: Fn(Duration)>(
    http: &H,
    sleep: &S,
    acme: &mut Acme<'_, H, S>,
    cf: &Cloudflare<'_, H>,
    cfg: &Config,
) -> Result<(), CoronaError> {
    let (order_url, order) = acme.new_order(&cfg.hosts)?;
    let requested_hosts = sanitize_log(&cfg.hosts.join(", "), LOG_LINE_MAX);
    println!("corona: order {} for {requested_hosts}", sanitize_log(&order_url, LOG_FIELD_MAX));

    let mut records: Vec<(String, String)> = Vec::new();
    let result = (|| -> Result<(), CoronaError> {
        let authzs: Vec<String> = order
            .get("authorizations")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| CoronaError::Acme("order missing authorizations".into()))?
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();

        for authz_url in authzs {
            let authz = acme.get(&authz_url)?;
            let host = authz
                .get("identifier")
                .and_then(|i| i.get("value"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let host_log = sanitize_log(&host, LOG_FIELD_MAX);
            if authz.get("status").and_then(serde_json::Value::as_str) == Some("valid") {
                println!("corona: {host_log}: already authorized");
                continue;
            }
            let (chal_url, token) = Acme::<H, S>::dns01_challenge(&authz)?;
            let txt_name = format!("_acme-challenge.{host}");
            let txt_val = acme.txt_value(&token);
            let (zone_id, zone) = cf.zone_for(&host)?;
            let rec_id = cf.create_txt(&zone_id, &txt_name, &txt_val, cfg.acme_txt_ttl)?;
            records.push((zone_id.clone(), rec_id.clone()));
            let zlabel = if zone.is_empty() { zone_id.as_str() } else { zone.as_str() };
            println!(
                "corona: {host_log}: TXT {} written to zone {} (record {})",
                sanitize_log(&txt_name, LOG_FIELD_MAX),
                sanitize_log(zlabel, LOG_FIELD_MAX),
                sanitize_log(&rec_id, LOG_FIELD_MAX)
            );

            let seen = wait_propagation(http, sleep, cfg, &txt_name, &txt_val);
            match seen {
                "visible" => println!("corona: {host_log}: TXT record visible in public DNS"),
                "assumed" => println!("corona: {host_log}: TXT record assumed published"),
                _ => println!("corona: {host_log}: TXT record not seen in public DNS yet; asking CA anyway"),
            }
            let _ = acme.post_json(&chal_url, Some(&json!({})), &[200])?;
            let _ = acme.poll(
                &authz_url,
                &["valid"],
                &["invalid", "revoked", "deactivated", "expired"],
                &format!("authorization for {host_log}"),
                180,
            )?;
            println!("corona: {host_log}: authorized");
        }

        let leaf = EcKey::generate(cfg.acme_key_type)?;
        let csr = leaf.csr_der(&cfg.hosts)?;
        let chain = acme.finalize(&order, &order_url, &csr)?;
        let cert_dir = Path::new(&cfg.acme_cert_dir);
        let state_dir = Path::new(&cfg.acme_state_dir);
        write_pair(cert_dir, &chain, &leaf)?;
        record_issued(state_dir, &chain, &cfg.hosts, &cfg.acme_directory)?;
        println!(
            "corona: certificate issued for {requested_hosts} -> {}/cert.pem",
            sanitize_log(&cfg.acme_cert_dir, LOG_FIELD_MAX)
        );
        Ok(())
    })();

    for (zone_id, rec_id) in records {
        if let Err(e) = cf.delete_record(&zone_id, &rec_id) {
            println!("corona: warning: could not remove TXT record {}: {e}", sanitize_log(&rec_id, LOG_FIELD_MAX));
        }
    }
    result
}

pub fn issue_with<H: HttpClient, S: Fn(Duration)>(http: &H, sleep: &S, cfg: &Config) -> Result<(), CoronaError> {
    if cfg.hosts.is_empty() {
        return Err(CoronaError::Config("no hostnames (EDGE_UI_HOST / EDGE_API_HOST / ACME_HOSTS)".into()));
    }
    let cf = Cloudflare::new(http, &cfg.cloudflare_api_token, &cfg.cloudflare_api, &cfg.cloudflare_zone_id);
    if !cf.has_token() {
        return Err(CoronaError::Acme("CLOUDFLARE_API_TOKEN is not set".into()));
    }
    let key_path = Path::new(&cfg.acme_state_dir).join("account.key");
    let acct_key = load_or_create_key(&key_path, cfg.acme_key_type)?;
    let mut acme = Acme::new(http, sleep, &cfg.acme_directory, acct_key, &cfg.acme_email)?;
    let kid = acme.register()?;
    println!(
        "corona: directory {}; account {}",
        sanitize_log(&cfg.acme_directory, LOG_FIELD_MAX),
        sanitize_log(&kid, LOG_FIELD_MAX)
    );

    for attempt in 1..=cfg.acme_order_attempts {
        match order_once(http, sleep, &mut acme, &cf, cfg) {
            Ok(()) => return Ok(()),
            Err(CoronaError::ValidationFailed(msg)) if attempt < cfg.acme_order_attempts => {
                println!(
                    "corona: warning: {}, retrying fresh order in {}s ({}/{})",
                    sanitize_log(&msg, LOG_LINE_MAX),
                    cfg.acme_retry_delay_secs,
                    attempt + 1,
                    cfg.acme_order_attempts
                );
                sleep(Duration::from_secs(cfg.acme_retry_delay_secs));
            }
            Err(CoronaError::ValidationFailed(msg)) => {
                return Err(CoronaError::ValidationFailed(format!("{msg} (after {} orders)", cfg.acme_order_attempts)));
            }
            Err(other) => return Err(other),
        }
    }
    Err(CoronaError::Acme("exhausted order attempts".into()))
}

pub fn ensure_with<H: HttpClient, S: Fn(Duration)>(http: &H, sleep: &S, cfg: &Config) -> Result<bool, CoronaError> {
    let cert_dir = Path::new(&cfg.acme_cert_dir);
    let state_dir = Path::new(&cfg.acme_state_dir);
    let st = cert_status(cert_dir, state_dir)?;
    let why = needs_issuance(&st, &cfg.hosts, cfg.acme_renew_days, cfg.acme_key_type);
    if why.is_empty() {
        return Ok(false);
    }
    println!("corona: issuing: {}", sanitize_log(&why, LOG_LINE_MAX));
    match issue_with(http, sleep, cfg) {
        Ok(()) => Ok(true),
        Err(err) => {
            println!("corona: error: issuance failed: {err}");
            let present = cert_status(cert_dir, state_dir).map(|s| s.present).unwrap_or(false);
            if !present
                && !cfg.hosts.is_empty()
                && let Ok(()) = write_placeholder(cert_dir, &cfg.hosts, cfg.acme_key_type)
            {
                println!("corona: warning: placeholder certificate written so proxy can start; retrying");
            }
            Err(err)
        }
    }
}

pub fn reload_caddy() {
    match Command::new("caddy")
        .args(["reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--force"])
        .output()
    {
        Ok(out) if out.status.success() => println!("corona: caddy reloaded with the new certificate"),
        Ok(out) => println!("corona: error: caddy reload exited with {}", out.status),
        Err(e) => println!(
            "corona: error: caddy reload failed ({}); serves new cert after restart",
            sanitize_log(&e.to_string(), LOG_LINE_MAX)
        ),
    }
}
