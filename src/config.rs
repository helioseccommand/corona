use std::collections::{BTreeMap, BTreeSet};

use crate::error::CoronaError;
use crate::http::Origin;

pub const LETSENCRYPT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const CLOUDFLARE_API_DEFAULT: &str = "https://api.cloudflare.com/client/v4";
pub const DOH_PRIMARY_DEFAULT: &str = "https://cloudflare-dns.com/dns-query";
pub const DOH_FALLBACK_DEFAULT: &str = "https://dns.google/resolve";
pub const USER_AGENT: &str = "heliosphere-corona/1 (+https://github.com/heliosec/corona)";
pub const LIBRARY_PLACEHOLDER: &str = "library.invalid";
pub const PLACEHOLDER_ORG: &str = "edge-acme placeholder";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    P384,
    P256,
}

impl KeyType {
    pub fn parse(raw: &str) -> Result<Self, CoronaError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "p384" => Ok(Self::P384),
            "p256" => Ok(Self::P256),
            other => {
                Err(CoronaError::Acme(format!("unsupported ACME_KEY_TYPE '{other}' (expected one of: p384, p256)")))
            }
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P384 => "p384",
            Self::P256 => "p256",
        }
    }

    #[must_use]
    pub const fn jws_alg(self) -> &'static str {
        match self {
            Self::P384 => "ES384",
            Self::P256 => "ES256",
        }
    }

    #[must_use]
    pub const fn jwk_crv(self) -> &'static str {
        match self {
            Self::P384 => "P-384",
            Self::P256 => "P-256",
        }
    }

    #[must_use]
    pub const fn coord_len(self) -> usize {
        match self {
            Self::P384 => 48,
            Self::P256 => 32,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Config {
    pub acme_directory: String,
    pub acme_email: String,
    pub acme_ca_bundle: String,
    pub acme_cert_dir: String,
    pub acme_state_dir: String,
    pub acme_renew_days: u64,
    pub acme_key_type: KeyType,
    pub acme_order_attempts: usize,
    pub acme_retry_delay_secs: u64,
    pub acme_retry_min_secs: u64,
    pub acme_retry_max_secs: u64,
    pub acme_retry_floor_validation_secs: u64,
    pub acme_check_interval_secs: u64,
    pub acme_propagation_check: String,
    pub acme_doh_url: String,
    pub acme_doh_fallback_url: String,
    pub acme_dns_grace_secs: u64,
    pub acme_propagation_timeout_secs: u64,
    pub acme_txt_ttl: u32,
    pub cloudflare_api_token: String,
    pub cloudflare_zone_id: String,
    pub cloudflare_api: String,
    pub caddy_data_dir: String,
    pub hosts: Vec<String>,
}

impl Config {
    pub fn from_env_map(env: &BTreeMap<String, String>) -> Result<Self, CoronaError> {
        let get = |k: &str, default: &str| -> String {
            env.get(k).map(|v| v.trim()).filter(|v| !v.is_empty()).unwrap_or(default).to_string()
        };
        let get_u64 = |k: &str, default: u64| -> u64 {
            env.get(k)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&v| v > 0 || k.ends_with("DELAY") || k.ends_with("GRACE"))
                .unwrap_or(default)
        };
        let key_type = KeyType::parse(&get("ACME_KEY_TYPE", "p384"))?;
        let acme_directory = get("ACME_DIRECTORY", LETSENCRYPT_DIRECTORY);
        let _ = Origin::parse(&acme_directory, true)?;
        let attempts_u64 = get_u64("ACME_ORDER_ATTEMPTS", 3).max(1);
        let attempts = usize::try_from(attempts_u64).unwrap_or(3);
        let ttl_u64 = get_u64("ACME_TXT_TTL", 120);
        let ttl = u32::try_from(ttl_u64).unwrap_or(120);

        Ok(Self {
            acme_directory,
            acme_email: get("ACME_EMAIL", ""),
            acme_ca_bundle: get("ACME_CA_BUNDLE", ""),
            acme_cert_dir: get("ACME_CERT_DIR", "/etc/caddy/certs"),
            acme_state_dir: get("ACME_STATE_DIR", "/data/edge-acme"),
            acme_renew_days: get_u64("ACME_RENEW_DAYS", 30),
            acme_key_type: key_type,
            acme_order_attempts: attempts,
            acme_retry_delay_secs: get_u64("ACME_RETRY_DELAY", 20),
            acme_retry_min_secs: get_u64("ACME_RETRY_MIN", 30),
            acme_retry_max_secs: get_u64("ACME_RETRY_MAX", 600),
            acme_retry_floor_validation_secs: get_u64("ACME_RETRY_FLOOR_VALIDATION", 300),
            acme_check_interval_secs: get_u64("ACME_CHECK_INTERVAL", 43_200),
            acme_propagation_check: get("ACME_PROPAGATION_CHECK", "doh"),
            acme_doh_url: get("ACME_DOH_URL", DOH_PRIMARY_DEFAULT),
            acme_doh_fallback_url: get("ACME_DOH_FALLBACK_URL", DOH_FALLBACK_DEFAULT),
            acme_dns_grace_secs: get_u64("ACME_DNS_GRACE", 15),
            acme_propagation_timeout_secs: get_u64("ACME_PROPAGATION_TIMEOUT", 300),
            acme_txt_ttl: ttl,
            cloudflare_api_token: get("CLOUDFLARE_API_TOKEN", ""),
            cloudflare_zone_id: get("CLOUDFLARE_ZONE_ID", ""),
            cloudflare_api: get("CLOUDFLARE_API", CLOUDFLARE_API_DEFAULT),
            caddy_data_dir: get("CADDY_DATA_DIR", "/data/caddy"),
            hosts: hosts_from_map(env),
        })
    }

    pub fn from_system_env() -> Result<Self, CoronaError> {
        let map: BTreeMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }
}

#[must_use]
pub fn hosts_from_map(env: &BTreeMap<String, String>) -> Vec<String> {
    let get = |k: &str| env.get(k).map_or("", |v| v.trim());
    let raw = if get("ACME_HOSTS").is_empty() {
        let mut parts = Vec::new();
        for key in ["EDGE_UI_HOST", "EDGE_API_HOST"] {
            let v = get(key);
            if !v.is_empty() {
                parts.push(v);
            }
        }
        let lib = get("EDGE_LIBRARY_HOST");
        if !lib.is_empty() && lib != LIBRARY_PLACEHOLDER {
            parts.push(lib);
        }
        parts.join(",")
    } else {
        get("ACME_HOSTS").to_string()
    };

    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for item in raw.split(',') {
        let norm = item.trim().trim_end_matches('.').to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            hosts.push(norm);
        }
    }
    hosts
}

#[must_use]
pub fn next_delay(
    previous: u64,
    is_validation_error: bool,
    retry_min: u64,
    retry_max: u64,
    floor_validation: u64,
) -> u64 {
    let floor = if is_validation_error { floor_validation } else { retry_min };
    let doubled = if previous > 0 { previous.saturating_mul(2) } else { floor };
    doubled.max(floor).min(retry_max)
}

#[must_use]
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from((b >> 4) & 0x0f);
            let lo = usize::from(b & 0x0f);
            if let Some(&c) = HEX.get(hi) {
                out.push(char::from(c));
            }
            if let Some(&c) = HEX.get(lo) {
                out.push(char::from(c));
            }
        }
    }
    out
}
