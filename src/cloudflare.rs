use serde_json::{Value, json};

use crate::config::url_encode;
use crate::error::{CoronaError, LOG_FIELD_MAX, sanitize_log};
use crate::http::HttpClient;

#[derive(Debug)]
pub struct Cloudflare<'a, H: HttpClient> {
    http: &'a H,
    token: String,
    api: String,
    fixed_zone: String,
}

impl<'a, H: HttpClient> Cloudflare<'a, H> {
    #[must_use]
    pub fn new(http: &'a H, token: &str, api: &str, fixed_zone: &str) -> Self {
        Self {
            http,
            token: token.to_string(),
            api: api.trim_end_matches('/').to_string(),
            fixed_zone: fixed_zone.to_string(),
        }
    }

    #[must_use]
    pub fn has_token(&self) -> bool {
        !self.token.is_empty()
    }

    fn call(&self, method: &str, path: &str, payload: Option<&Value>) -> Result<Value, CoronaError> {
        let body = payload
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| CoronaError::Cloudflare(format!("encode payload: {e}")))?;
        let auth = format!("Bearer {}", self.token);
        let url = format!("{}{path}", self.api);
        let resp = self.http.request(
            method,
            &url,
            body.as_deref(),
            &[("Authorization", &auth), ("Content-Type", "application/json")],
        )?;
        let data: Value = if resp.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&resp.body).unwrap_or_else(|_| json!({}))
        };
        let success = data.get("success").and_then(Value::as_bool).unwrap_or(true);
        if !(200..300).contains(&resp.status) || !success {
            let errs: Vec<String> = data
                .get("errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(10)
                        .map(|e| {
                            let raw = e
                                .get("message")
                                .and_then(Value::as_str)
                                .map_or_else(|| e.to_string(), ToString::to_string);
                            sanitize_log(&raw, LOG_FIELD_MAX)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let detail = if errs.is_empty() {
                sanitize_log(&String::from_utf8_lossy(&resp.body), 200)
            } else {
                sanitize_log(&errs.join("; "), 512)
            };
            return Err(CoronaError::Cloudflare(format!(
                "Cloudflare {method} {} -> {}: {detail}",
                sanitize_log(path, LOG_FIELD_MAX),
                resp.status
            )));
        }
        Ok(data)
    }

    pub fn zone_for(&self, host: &str) -> Result<(String, String), CoronaError> {
        if !self.fixed_zone.is_empty() {
            return Ok((self.fixed_zone.clone(), String::new()));
        }
        let mut zone = host;
        while let Some((_, parent)) = zone.split_once('.') {
            let path = format!("/zones?name={}&status=active", url_encode(zone));
            let data = self.call("GET", &path, None)?;
            if let Some(first) = data.get("result").and_then(Value::as_array).and_then(|a| a.first()) {
                let id = first.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                let name = first.get("name").and_then(Value::as_str).unwrap_or(zone).to_string();
                if !id.is_empty() {
                    return Ok((id, name));
                }
            }
            zone = parent;
        }
        Err(CoronaError::Cloudflare(format!(
            "the token cannot see a zone for {}: it needs Zone:Zone:Read to find it,              or give the zone id (CLOUDFLARE_ZONE_ID) so no lookup is needed",
            sanitize_log(host, LOG_FIELD_MAX)
        )))
    }

    pub fn create_txt(&self, zone_id: &str, name: &str, content: &str, ttl: u32) -> Result<String, CoronaError> {
        let payload = json!({
            "type": "TXT",
            "name": name,
            "content": content,
            "ttl": ttl,
            "comment": "ACME dns-01 (corona)",
        });
        let data = self.call("POST", &format!("/zones/{zone_id}/dns_records"), Some(&payload))?;
        let id = data
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| CoronaError::Cloudflare("Cloudflare create_txt response missing result.id".into()))?;
        Ok(id.to_string())
    }

    pub fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), CoronaError> {
        let _ = self.call("DELETE", &format!("/zones/{zone_id}/dns_records/{record_id}"), None)?;
        Ok(())
    }

    pub fn preflight(&self, hosts: &[String]) -> Result<Vec<String>, CoronaError> {
        let mut lines = Vec::new();
        if !self.fixed_zone.is_empty() {
            let data = self.call("GET", &format!("/zones/{}/dns_records?per_page=1", self.fixed_zone), None)?;
            let count = data
                .get("result_info")
                .and_then(|r| r.get("total_count"))
                .and_then(Value::as_u64)
                .map_or_else(|| "?".to_string(), |n| n.to_string());
            lines.push(format!(
                "zone id {}: DNS readable ({count} record(s)); the token needs Zone:DNS:Edit on it",
                self.fixed_zone
            ));
            return Ok(lines);
        }
        for host in hosts {
            let (zone_id, zone) = self.zone_for(host)?;
            lines.push(format!(
                "{}: zone {} (id {})",
                sanitize_log(host, LOG_FIELD_MAX),
                sanitize_log(&zone, LOG_FIELD_MAX),
                sanitize_log(&zone_id, LOG_FIELD_MAX)
            ));
        }
        Ok(lines)
    }
}
