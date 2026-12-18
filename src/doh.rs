use std::time::{Duration, Instant};

use serde_json::Value;

use crate::config::{Config, url_encode};
use crate::error::{LOG_FIELD_MAX, sanitize_log};
use crate::http::HttpClient;

fn txt_visible<H: HttpClient>(http: &H, doh_url: &str, name: &str, value: &str) -> Option<bool> {
    let url = format!("{doh_url}?name={}&type=TXT", url_encode(name));
    let Ok(resp) = http.request("GET", &url, None, &[("Accept", "application/dns-json")]) else {
        println!("corona: public DNS check through {} unavailable", sanitize_log(doh_url, LOG_FIELD_MAX));
        return None;
    };
    if resp.status != 200 {
        return Some(false);
    }
    let Ok(doc) = serde_json::from_slice::<Value>(&resp.body) else {
        return Some(false);
    };
    let found = doc.get("Answer").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().filter_map(|a| a.get("data").and_then(Value::as_str)).any(|d| d.trim_matches('"') == value)
    });
    Some(found)
}

/// Non-fatal `DoH` propagation check; returns `"visible"`, `"assumed"`, or `""`.
pub fn wait_propagation<H: HttpClient, S: Fn(Duration)>(
    http: &H,
    sleep: &S,
    cfg: &Config,
    name: &str,
    value: &str,
) -> &'static str {
    if cfg.acme_propagation_check.eq_ignore_ascii_case("off") {
        return "assumed";
    }
    let endpoints: Vec<&str> =
        [cfg.acme_doh_url.as_str(), cfg.acme_doh_fallback_url.as_str()].into_iter().filter(|u| !u.is_empty()).collect();
    if endpoints.is_empty() {
        return "assumed";
    }
    let deadline = Instant::now() + Duration::from_secs(cfg.acme_propagation_timeout_secs);
    while Instant::now() < deadline {
        let mut reachable = false;
        for &doh in &endpoints {
            if let Some(seen) = txt_visible(http, doh, name, value) {
                if seen {
                    return "visible";
                }
                reachable = true;
            }
        }
        if !reachable {
            let joined = endpoints.iter().map(|u| sanitize_log(u, LOG_FIELD_MAX)).collect::<Vec<_>>().join(", ");
            println!(
                "corona: no DNS-over-HTTPS endpoint reachable ({joined}); taking the record as published after {}s",
                cfg.acme_dns_grace_secs
            );
            sleep(Duration::from_secs(cfg.acme_dns_grace_secs));
            return "assumed";
        }
        sleep(Duration::from_secs(10));
    }
    ""
}
