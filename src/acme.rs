use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::crypto::{EcKey, b64u};
use crate::error::{CoronaError, LOG_FIELD_MAX, sanitize_log};
use crate::http::{HttpClient, HttpResponse, Origin};

#[must_use]
pub fn problem(status: u16, raw: &[u8]) -> String {
    let Ok(doc) = serde_json::from_slice::<Value>(raw) else {
        let preview = sanitize_log(&String::from_utf8_lossy(raw), 300);
        return format!("HTTP {status}: {preview}");
    };
    let kind = sanitize_log(doc.get("type").and_then(Value::as_str).unwrap_or("error"), LOG_FIELD_MAX);
    let detail = sanitize_log(doc.get("detail").and_then(Value::as_str).unwrap_or(""), 512);
    let mut text = format!("{kind}: {detail}").trim().to_string();
    if let Some(subs) = doc.get("subproblems").and_then(Value::as_array) {
        for sub in subs.iter().take(10) {
            let ident = sanitize_log(
                sub.get("identifier").and_then(|i| i.get("value")).and_then(Value::as_str).unwrap_or(""),
                LOG_FIELD_MAX,
            );
            let sdet = sanitize_log(sub.get("detail").and_then(Value::as_str).unwrap_or(""), LOG_FIELD_MAX);
            let _ = write!(text, "; {ident}: {sdet}");
        }
    }
    format!("HTTP {status} {text}")
}

pub struct Acme<'a, H: HttpClient, S: Fn(Duration)> {
    http: &'a H,
    sleep: &'a S,
    pub directory_url: String,
    origin: Origin,
    key: EcKey,
    email: String,
    dir: Option<Value>,
    nonce: String,
    kid: String,
}

impl<H: HttpClient, S: Fn(Duration)> std::fmt::Debug for Acme<'_, H, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acme")
            .field("directory_url", &self.directory_url)
            .field("key", &self.key)
            .field("has_kid", &!self.kid.is_empty())
            .finish_non_exhaustive()
    }
}

impl<'a, H: HttpClient, S: Fn(Duration)> Acme<'a, H, S> {
    pub fn new(http: &'a H, sleep: &'a S, directory_url: &str, key: EcKey, email: &str) -> Result<Self, CoronaError> {
        Self::build(http, sleep, directory_url, key, email, true)
    }

    /// Creates an ACME client with explicit `https_only` control for local mock API tests.
    ///
    /// Available only in `test` or debug builds so release builds always require an `https` directory URL.
    #[cfg(any(test, debug_assertions))]
    pub fn with_https_only(
        http: &'a H,
        sleep: &'a S,
        directory_url: &str,
        key: EcKey,
        email: &str,
        https_only: bool,
    ) -> Result<Self, CoronaError> {
        Self::build(http, sleep, directory_url, key, email, https_only)
    }

    fn build(
        http: &'a H,
        sleep: &'a S,
        directory_url: &str,
        key: EcKey,
        email: &str,
        https_only: bool,
    ) -> Result<Self, CoronaError> {
        let origin = Origin::parse(directory_url, https_only)?;
        Ok(Self {
            http,
            sleep,
            directory_url: directory_url.to_string(),
            origin,
            key,
            email: email.to_string(),
            dir: None,
            nonce: String::new(),
            kid: String::new(),
        })
    }

    fn check_origin(&self, url: &str, label: &str) -> Result<(), CoronaError> {
        let https_only = self.origin.scheme == "https";
        let candidate = Origin::parse(url, https_only).map_err(|e| {
            CoronaError::Acme(format!("invalid {label} URL '{}': {e}", sanitize_log(url, LOG_FIELD_MAX)))
        })?;
        if candidate != self.origin {
            return Err(CoronaError::Acme(format!(
                "{label} URL origin {candidate} does not match directory origin {}",
                self.origin
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn txt_value(&self, token: &str) -> String {
        let key_auth = format!("{token}.{}", self.key.thumbprint());
        b64u(&Sha256::digest(key_auth.as_bytes()))
    }

    fn build_jws(&self, url: &str, payload: Option<&Value>) -> Result<Vec<u8>, CoronaError> {
        let alg = self.key.key_type().jws_alg();
        let protected = if self.kid.is_empty() {
            json!({ "alg": alg, "jwk": self.key.jwk(), "nonce": self.nonce, "url": url })
        } else {
            json!({ "alg": alg, "kid": self.kid, "nonce": self.nonce, "url": url })
        };
        let protected_b64 = b64u(
            serde_json::to_string(&protected)
                .map_err(|e| CoronaError::Acme(format!("encode protected: {e}")))?
                .as_bytes(),
        );
        let payload_b64 = match payload {
            None => String::new(), // POST-as-GET (RFC 8555 §6.3)
            Some(v) => b64u(
                serde_json::to_string(v).map_err(|e| CoronaError::Acme(format!("encode payload: {e}")))?.as_bytes(),
            ),
        };
        let sig = self.key.sign_jws(&protected_b64, &payload_b64);
        serde_json::to_vec(&json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": sig,
        }))
        .map_err(|e| CoronaError::Acme(format!("encode JWS: {e}")))
    }

    fn directory_field(&mut self, field: &str) -> Result<String, CoronaError> {
        if self.dir.is_none() {
            let resp = self.http.request("GET", &self.directory_url, None, &[])?;
            if resp.status != 200 {
                return Err(CoronaError::Acme(format!(
                    "directory {}: {}",
                    self.directory_url,
                    problem(resp.status, &resp.body)
                )));
            }
            let doc: Value = serde_json::from_slice(&resp.body)
                .map_err(|e| CoronaError::Acme(format!("invalid directory JSON: {e}")))?;
            self.dir = Some(doc);
        }
        let url = self
            .dir
            .as_ref()
            .and_then(|d| d.get(field))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| CoronaError::Acme(format!("directory missing '{field}'")))?;
        self.check_origin(&url, field)?;
        Ok(url)
    }

    fn fetch_nonce(&mut self) -> Result<(), CoronaError> {
        let url = self.directory_field("newNonce")?;
        let resp = self.http.request("HEAD", &url, None, &[])?;
        if resp.status != 200 && resp.status != 204 {
            return Err(CoronaError::Acme(format!("newNonce answered unexpected HTTP {}", resp.status)));
        }
        let nonce = resp.headers.get("replay-nonce").cloned().unwrap_or_default();
        if nonce.is_empty() {
            return Err(CoronaError::Acme(format!("newNonce answered {} without a Replay-Nonce", resp.status)));
        }
        self.nonce = nonce;
        Ok(())
    }

    pub fn post(&mut self, url: &str, payload: Option<&Value>, accept: &str) -> Result<HttpResponse, CoronaError> {
        self.check_origin(url, "ACME request")?;
        for attempt in 0..4 {
            if self.nonce.is_empty() {
                self.fetch_nonce()?;
            }
            let jws = self.build_jws(url, payload)?;
            let resp = self.http.request(
                "POST",
                url,
                Some(&jws),
                &[("Content-Type", "application/jose+json"), ("Accept", accept)],
            )?;
            self.nonce = resp.headers.get("replay-nonce").cloned().unwrap_or_default();
            if resp.status == 400 && resp.body.windows(8).any(|w| w == b"badNonce") && attempt < 3 {
                continue;
            }
            return Ok(resp);
        }
        Err(CoronaError::Acme("badNonce four times in a row".into()))
    }

    pub fn post_json(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        ok: &[u16],
    ) -> Result<(Value, BTreeMap<String, String>), CoronaError> {
        let resp = self.post(url, payload, "application/json")?;
        if !ok.contains(&resp.status) {
            return Err(CoronaError::Acme(format!(
                "{}: {}",
                sanitize_log(url, LOG_FIELD_MAX),
                problem(resp.status, &resp.body)
            )));
        }
        let doc = if resp.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&resp.body).map_err(|e| {
                CoronaError::Acme(format!("invalid JSON from {}: {e}", sanitize_log(url, LOG_FIELD_MAX)))
            })?
        };
        Ok((doc, resp.headers))
    }

    pub fn register(&mut self) -> Result<String, CoronaError> {
        let url = self.directory_field("newAccount")?;
        let mut body = json!({ "termsOfServiceAgreed": true });
        if !self.email.is_empty()
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("contact".into(), json!([format!("mailto:{}", self.email)]));
        }
        let (_, headers) = self.post_json(&url, Some(&body), &[200, 201])?;
        let kid = headers.get("location").cloned().unwrap_or_default();
        if kid.is_empty() {
            return Err(CoronaError::Acme("newAccount answered without a Location (account URL)".into()));
        }
        self.check_origin(&kid, "account")?;
        self.kid.clone_from(&kid);
        Ok(kid)
    }

    pub fn new_order(&mut self, hosts: &[String]) -> Result<(String, Value), CoronaError> {
        let url = self.directory_field("newOrder")?;
        let idents: Vec<Value> = hosts.iter().map(|h| json!({ "type": "dns", "value": h })).collect();
        let (order, headers) = self.post_json(&url, Some(&json!({ "identifiers": idents })), &[201])?;
        let loc = headers.get("location").cloned().unwrap_or_default();
        if loc.is_empty() {
            return Err(CoronaError::Acme("newOrder answered without a Location (order URL)".into()));
        }
        self.check_origin(&loc, "order")?;
        Ok((loc, order))
    }

    pub fn get(&mut self, url: &str) -> Result<Value, CoronaError> {
        let (doc, _) = self.post_json(url, None, &[200])?;
        Ok(doc)
    }

    pub fn dns01_challenge(authz: &Value) -> Result<(String, String), CoronaError> {
        let challenges = authz.get("challenges").and_then(Value::as_array);
        if let Some(list) = challenges {
            for ch in list {
                if ch.get("type").and_then(Value::as_str) == Some("dns-01") {
                    let url = ch.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                    let token = ch.get("token").and_then(Value::as_str).unwrap_or("").to_string();
                    if !url.is_empty() && !token.is_empty() {
                        return Ok((url, token));
                    }
                }
            }
            let offered: Vec<String> = list
                .iter()
                .filter_map(|c| c.get("type").and_then(Value::as_str))
                .take(10)
                .map(|t| sanitize_log(t, 64))
                .collect();
            let host = sanitize_log(
                authz.get("identifier").and_then(|i| i.get("value")).and_then(Value::as_str).unwrap_or("?"),
                LOG_FIELD_MAX,
            );
            return Err(CoronaError::Acme(format!("no dns-01 challenge offered for {host} (offered: {offered:?})")));
        }
        Err(CoronaError::Acme("authorization missing challenges array".into()))
    }

    pub fn poll(
        &mut self,
        url: &str,
        done: &[&str],
        failed: &[&str],
        what: &str,
        timeout_secs: u64,
    ) -> Result<Value, CoronaError> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let resp = self.post(url, None, "application/json")?;
            if resp.status != 200 {
                return Err(CoronaError::Acme(format!("{what}: {}", problem(resp.status, &resp.body))));
            }
            let data: Value = serde_json::from_slice(&resp.body)
                .map_err(|e| CoronaError::Acme(format!("{what}: invalid JSON: {e}")))?;
            let state = data.get("status").and_then(Value::as_str).unwrap_or("");
            if done.contains(&state) {
                return Ok(data);
            }
            if failed.contains(&state) {
                let mut err = data.get("error").cloned().unwrap_or(Value::Null);
                if let Some(chs) = data.get("challenges").and_then(Value::as_array) {
                    for ch in chs {
                        if let Some(ce) = ch.get("error")
                            && !ce.is_null()
                        {
                            err = ce.clone();
                        }
                    }
                }
                let etype = sanitize_log(err.get("type").and_then(Value::as_str).unwrap_or(""), LOG_FIELD_MAX);
                let edet = sanitize_log(err.get("detail").and_then(Value::as_str).unwrap_or(""), 512);
                return Err(CoronaError::ValidationFailed(
                    format!("{what} {}: {etype} {edet}", sanitize_log(state, 64)).trim().to_string(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(CoronaError::Acme(format!(
                    "{what} still {} after {timeout_secs}s",
                    sanitize_log(state, 64)
                )));
            }
            let retry_after = resp
                .headers
                .get("retry-after")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(3)
                .min(15);
            (self.sleep)(Duration::from_secs(retry_after));
        }
    }

    pub fn finalize(&mut self, order: &Value, order_url: &str, csr_der: &[u8]) -> Result<Vec<u8>, CoronaError> {
        let fin_url = order
            .get("finalize")
            .and_then(Value::as_str)
            .ok_or_else(|| CoronaError::Acme("order missing finalize URL".into()))?;
        let _ = self.post_json(fin_url, Some(&json!({ "csr": b64u(csr_der) })), &[200])?;
        let done = self.poll(order_url, &["valid"], &["invalid"], "order", 300)?;
        let cert_url = done
            .get("certificate")
            .and_then(Value::as_str)
            .ok_or_else(|| CoronaError::Acme("valid order missing certificate URL".into()))?;
        let resp = self.post(cert_url, None, "application/pem-certificate-chain")?;
        if resp.status != 200 {
            return Err(CoronaError::Acme(format!("certificate download: {}", problem(resp.status, &resp.body))));
        }
        Ok(resp.body)
    }
}
