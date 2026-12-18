use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ::time::format_description::well_known::Rfc3339;
use ::time::{Duration, OffsetDateTime};
use p256::ecdsa::signature::Signer as _;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

use crate::config::{KeyType, PLACEHOLDER_ORG};
use crate::error::CoronaError;

#[must_use]
pub fn b64u(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().saturating_mul(4).saturating_div(3).saturating_add(4));
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        for (cond, shift) in [(true, 18), (true, 12), (chunk.len() > 1, 6), (chunk.len() > 2, 0)] {
            if cond {
                let idx = usize::try_from((triple >> shift) & 0x3f).unwrap_or(0);
                if let Some(&c) = TABLE.get(idx) {
                    out.push(char::from(c));
                }
            }
        }
    }
    out
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[derive(Clone)]
pub enum EcKey {
    P384(p384::SecretKey),
    P256(p256::SecretKey),
}

impl std::fmt::Debug for EcKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EcKey({})", self.key_type().as_str())
    }
}

impl EcKey {
    pub fn generate(key_type: KeyType) -> Result<Self, CoronaError> {
        let mut bytes = [0u8; 48];
        getrandom::getrandom(&mut bytes).map_err(|e| CoronaError::Io(format!("CSPRNG failed: {e}")))?;
        match key_type {
            KeyType::P384 => loop {
                if let Ok(sk) = p384::SecretKey::from_slice(&bytes) {
                    return Ok(Self::P384(sk));
                }
                getrandom::getrandom(&mut bytes).map_err(|e| CoronaError::Io(format!("CSPRNG failed: {e}")))?;
            },
            KeyType::P256 => loop {
                if let Ok(sk) = p256::SecretKey::from_slice(bytes.get(..32).unwrap_or(&[])) {
                    return Ok(Self::P256(sk));
                }
                getrandom::getrandom(&mut bytes).map_err(|e| CoronaError::Io(format!("CSPRNG failed: {e}")))?;
            },
        }
    }

    pub fn from_pem(pem: &str) -> Result<Self, CoronaError> {
        if let Ok(sk) = p384::SecretKey::from_pkcs8_pem(pem) {
            return Ok(Self::P384(sk));
        }
        if let Ok(sk) = p256::SecretKey::from_pkcs8_pem(pem) {
            return Ok(Self::P256(sk));
        }
        if let Ok(sk) = p384::SecretKey::from_sec1_pem(pem) {
            return Ok(Self::P384(sk));
        }
        if let Ok(sk) = p256::SecretKey::from_sec1_pem(pem) {
            return Ok(Self::P256(sk));
        }
        Err(CoronaError::Acme("unsupported or unreadable EC private key PEM (expected P-256 or P-384)".into()))
    }

    pub fn to_pkcs8_pem(&self) -> Result<String, CoronaError> {
        match self {
            Self::P384(sk) => sk
                .to_pkcs8_pem(LineEnding::LF)
                .map(|z| z.to_string())
                .map_err(|e| CoronaError::Io(format!("encode P-384 PKCS8: {e}"))),
            Self::P256(sk) => sk
                .to_pkcs8_pem(LineEnding::LF)
                .map(|z| z.to_string())
                .map_err(|e| CoronaError::Io(format!("encode P-256 PKCS8: {e}"))),
        }
    }

    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::P384(_) => KeyType::P384,
            Self::P256(_) => KeyType::P256,
        }
    }

    /// Public JWK; `serde_json::Map` keeps keys sorted for RFC 7638.
    #[must_use]
    pub fn jwk(&self) -> Value {
        match self {
            Self::P384(sk) => {
                let pt = sk.public_key().to_encoded_point(false);
                let x = pt.x().map_or(&[][..], AsRef::as_ref);
                let y = pt.y().map_or(&[][..], AsRef::as_ref);
                json!({ "crv": "P-384", "kty": "EC", "x": b64u(x), "y": b64u(y) })
            }
            Self::P256(sk) => {
                let pt = sk.public_key().to_encoded_point(false);
                let x = pt.x().map_or(&[][..], AsRef::as_ref);
                let y = pt.y().map_or(&[][..], AsRef::as_ref);
                json!({ "crv": "P-256", "kty": "EC", "x": b64u(x), "y": b64u(y) })
            }
        }
    }

    #[must_use]
    pub fn thumbprint(&self) -> String {
        let jwk = self.jwk();
        let canonical = serde_json::to_string(&jwk).unwrap_or_default();
        b64u(&Sha256::digest(canonical.as_bytes()))
    }

    #[must_use]
    pub fn sign_jws(&self, protected_b64: &str, payload_b64: &str) -> String {
        let input = format!("{protected_b64}.{payload_b64}");
        match self {
            Self::P384(sk) => {
                let signing = p384::ecdsa::SigningKey::from(sk);
                let sig: p384::ecdsa::Signature = signing.sign(input.as_bytes());
                b64u(&sig.to_bytes())
            }
            Self::P256(sk) => {
                let signing = p256::ecdsa::SigningKey::from(sk);
                let sig: p256::ecdsa::Signature = signing.sign(input.as_bytes());
                b64u(&sig.to_bytes())
            }
        }
    }

    pub fn csr_der(&self, hosts: &[String]) -> Result<Vec<u8>, CoronaError> {
        let pem = self.to_pkcs8_pem()?;
        let kp = KeyPair::from_pem(&pem).map_err(|e| CoronaError::Io(format!("rcgen KeyPair from PEM: {e}")))?;
        let mut params = CertificateParams::default();
        if let Some(first) = hosts.first() {
            params.distinguished_name.push(DnType::CommonName, first.as_str());
        }
        params.subject_alt_names = hosts
            .iter()
            .map(|h| {
                h.as_str()
                    .try_into()
                    .map(SanType::DnsName)
                    .map_err(|e| CoronaError::Config(format!("invalid DNS name '{h}': {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let csr = params.serialize_request(&kp).map_err(|e| CoronaError::Io(format!("CSR serialize: {e}")))?;
        Ok(csr.der().to_vec())
    }
}

pub fn load_or_create_key(path: &Path, key_type: KeyType) -> Result<EcKey, CoronaError> {
    if path.exists() {
        let raw = fs::read_to_string(path).map_err(|e| CoronaError::Io(format!("read {}: {e}", path.display())))?;
        return EcKey::from_pem(&raw);
    }
    let key = EcKey::generate(key_type)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| CoronaError::Io(format!("mkdir {}: {e}", parent.display())))?;
    }
    atomic_write(path, key.to_pkcs8_pem()?.as_bytes(), 0o600)?;
    Ok(key)
}

fn atomic_write(dest: &Path, data: &[u8], mode: u32) -> Result<(), CoronaError> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| CoronaError::Io(format!("mkdir {}: {e}", parent.display())))?;
    let mut rand = [0u8; 8];
    getrandom::getrandom(&mut rand).map_err(|e| CoronaError::Io(format!("CSPRNG failed: {e}")))?;
    let suffix = u64::from_be_bytes(rand);
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{fname}.{}.{suffix:016x}.tmp", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| CoronaError::Io(format!("create {}: {e}", tmp.display())))?;
    file.write_all(data).and_then(|()| file.sync_all()).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CoronaError::Io(format!("write {}: {e}", tmp.display()))
    })?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| CoronaError::Io(format!("chmod {}: {e}", tmp.display())))?;
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CoronaError::Io(format!("rename -> {}: {e}", dest.display()))
    })
}

pub fn write_pair(cert_dir: &Path, cert_pem: &[u8], key: &EcKey) -> Result<(), CoronaError> {
    atomic_write(&cert_dir.join("key.pem"), key.to_pkcs8_pem()?.as_bytes(), 0o600)?;
    atomic_write(&cert_dir.join("cert.pem"), cert_pem, 0o644)?;
    Ok(())
}

pub fn write_placeholder(cert_dir: &Path, hosts: &[String], key_type: KeyType) -> Result<(), CoronaError> {
    let key = EcKey::generate(key_type)?;
    let pem = key.to_pkcs8_pem()?;
    let kp = KeyPair::from_pem(&pem).map_err(|e| CoronaError::Io(format!("rcgen KeyPair: {e}")))?;
    let mut params = CertificateParams::default();
    if let Some(first) = hosts.first() {
        params.distinguished_name.push(DnType::CommonName, first.as_str());
    }
    params.distinguished_name.push(DnType::OrganizationName, PLACEHOLDER_ORG);
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(1);
    params.subject_alt_names = hosts.iter().filter_map(|h| h.as_str().try_into().ok().map(SanType::DnsName)).collect();
    let cert = params.self_signed(&kp).map_err(|e| CoronaError::Io(format!("self-signed placeholder: {e}")))?;
    write_pair(cert_dir, cert.pem().as_bytes(), &key)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedRecord {
    pub fingerprint: String,
    pub issuer: String,
    pub hosts: Vec<String>,
    pub directory: String,
    pub issued_at: String,
}

fn issued_record_path(state_dir: &Path) -> PathBuf {
    state_dir.join("issued.json")
}

#[must_use]
pub fn issued_fingerprint(state_dir: &Path) -> String {
    fs::read_to_string(issued_record_path(state_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<IssuedRecord>(&s).ok())
        .map(|r| r.fingerprint)
        .unwrap_or_default()
}

pub fn record_issued(state_dir: &Path, cert_pem: &[u8], hosts: &[String], directory: &str) -> Result<(), CoronaError> {
    let der = first_cert_der(cert_pem)?;
    let (_, cert) =
        X509Certificate::from_der(&der).map_err(|e| CoronaError::Io(format!("parse issued cert DER: {e}")))?;
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
    let rec = IssuedRecord {
        fingerprint: sha256_hex(&der),
        issuer: format_issuer(&cert),
        hosts: hosts.to_vec(),
        directory: directory.to_string(),
        issued_at: now,
    };
    let bytes = serde_json::to_vec(&rec).map_err(|e| CoronaError::Io(format!("encode issued.json: {e}")))?;
    atomic_write(&issued_record_path(state_dir), &bytes, 0o644)
}

fn first_cert_der(pem: &[u8]) -> Result<Vec<u8>, CoronaError> {
    let (_, parsed) = parse_x509_pem(pem).map_err(|e| CoronaError::Io(format!("parse cert PEM: {e}")))?;
    Ok(parsed.contents)
}

fn format_issuer(cert: &X509Certificate<'_>) -> String {
    // Match cryptography's rfc4514_string() (no spaces after commas).
    cert.issuer().to_string().replace(", ", ",")
}

fn cert_key_type(cert: &X509Certificate<'_>) -> &'static str {
    // secp384r1 = 1.3.132.0.34, prime256v1 = 1.2.840.10045.3.1.7
    let spki = cert.public_key();
    if let Some(params) = &spki.algorithm.parameters
        && let Ok(oid) = params.as_oid()
    {
        return match oid.to_id_string().as_str() {
            "1.3.132.0.34" => "p384",
            "1.2.840.10045.3.1.7" => "p256",
            _ => "other",
        };
    }
    "other"
}

#[derive(Debug, Clone, Serialize)]
pub struct CertStatus {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing)]
    pub not_after_ts: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sans: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
}

impl CertStatus {
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            present: false,
            not_after: None,
            not_after_ts: None,
            sans: None,
            issuer: None,
            placeholder: None,
            fingerprint: None,
            managed: None,
            key_type: None,
        }
    }
}

pub fn cert_status(cert_dir: &Path, state_dir: &Path) -> Result<CertStatus, CoronaError> {
    let path = cert_dir.join("cert.pem");
    if !path.exists() {
        return Ok(CertStatus::absent());
    }
    let raw = fs::read(&path).map_err(|e| CoronaError::Io(format!("read {}: {e}", path.display())))?;
    let der = first_cert_der(&raw)?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|e| CoronaError::Io(format!("parse cert DER: {e}")))?;

    let mut sans: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    sans.sort();

    let issuer = format_issuer(&cert);
    let fp = sha256_hex(&der);
    let managed = !fp.is_empty() && fp == issued_fingerprint(state_dir);
    let ts = cert.validity().not_after.timestamp();
    let iso = OffsetDateTime::from_unix_timestamp(ts).ok().and_then(|dt| dt.format(&Rfc3339).ok()).unwrap_or_default();

    Ok(CertStatus {
        present: true,
        not_after: Some(iso),
        not_after_ts: Some(ts),
        sans: Some(sans),
        issuer: Some(issuer.clone()),
        placeholder: Some(issuer.contains(PLACEHOLDER_ORG)),
        fingerprint: Some(fp),
        managed: Some(managed),
        key_type: Some(cert_key_type(&cert).to_string()),
    })
}

#[must_use]
pub fn needs_issuance(status: &CertStatus, hosts: &[String], renew_days: u64, key_type: KeyType) -> String {
    if !status.present {
        return "no certificate yet".into();
    }
    if status.placeholder.unwrap_or(false) {
        return "only the placeholder is in place".into();
    }
    if !status.managed.unwrap_or(false) {
        let issuer = status.issuer.as_deref().unwrap_or("");
        return format!("the certificate on disk was not issued by this client (issuer {issuer}); replacing it");
    }
    if let Some(actual) = status.key_type.as_deref()
        && actual != key_type.as_str()
    {
        return format!("certificate key type {actual} does not match configured {}", key_type.as_str());
    }
    let sans = status.sans.as_deref().unwrap_or(&[]);
    let missing: Vec<&str> = hosts.iter().map(String::as_str).filter(|h| !sans.iter().any(|s| s == h)).collect();
    if !missing.is_empty() {
        return format!("certificate does not cover {}", missing.join(", "));
    }
    if let Some(ts) = status.not_after_ts {
        let now_ts = OffsetDateTime::now_utc().unix_timestamp();
        let left_secs = ts.saturating_sub(now_ts);
        let renew_secs = i64::try_from(renew_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        if left_secs < renew_secs {
            let days = left_secs / 86_400;
            return format!("expires in {days} day(s)");
        }
    }
    String::new()
}

/// Remove cached Caddy ACME leaf certs whose curve differs from `want`; skips `local`.
#[must_use]
pub fn prune_mismatched_caddy_certs(hosts: &[String], want: KeyType, caddy_data_dir: &Path) -> Vec<String> {
    let certs_root = caddy_data_dir.join("certificates");
    let Ok(issuer_entries) = fs::read_dir(&certs_root) else {
        return Vec::new();
    };
    let mut issuers: Vec<PathBuf> = issuer_entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.file_name().and_then(|n| n.to_str()) != Some("local"))
        .collect();
    issuers.sort();

    let mut wanted: Vec<String> =
        hosts.iter().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
    wanted.sort();
    wanted.dedup();

    let mut pruned = Vec::new();
    for issuer_dir in issuers {
        for host in &wanted {
            let host_dir = issuer_dir.join(host);
            let Ok(files) = fs::read_dir(&host_dir) else {
                continue;
            };
            for entry in files.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("crt") || !path.is_file() {
                    continue;
                }
                let Ok(raw) = fs::read(&path) else { continue };
                let Ok(der) = first_cert_der(&raw) else { continue };
                let Ok((_, cert)) = X509Certificate::from_der(&der) else { continue };
                let actual = cert_key_type(&cert);
                if actual == want.as_str() {
                    continue;
                }
                for ext in ["crt", "key", "json"] {
                    let target = path.with_extension(ext);
                    if target.exists() {
                        let _ = fs::remove_file(&target);
                    }
                }
                if !pruned.contains(host) {
                    pruned.push(host.clone());
                }
            }
            let _ = fs::remove_dir(&host_dir);
        }
    }
    pruned
}
