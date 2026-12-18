use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

use crate::config::USER_AGENT;
use crate::error::{CoronaError, LOG_FIELD_MAX, sanitize_log};

/// Normalized URL origin `(scheme, host, port)` for same-origin validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Origin {
    /// Parses the origin `(scheme, host, port)` of an `http` or `https` URL.
    ///
    /// Rejects empty strings, control characters, backslashes, embedded userinfo,
    /// invalid or zero ports, and (when `https_only` is `true`) non-`https` schemes.
    pub fn parse(raw: &str, https_only: bool) -> Result<Self, CoronaError> {
        let label = sanitize_log(raw, LOG_FIELD_MAX);
        if raw.is_empty() || raw.contains('\\') || raw.chars().any(char::is_control) {
            return Err(CoronaError::Config(format!("invalid URL '{label}'")));
        }
        let uri: ureq::http::Uri = raw.parse().map_err(|_| CoronaError::Config(format!("invalid URL '{label}'")))?;
        let scheme = uri
            .scheme_str()
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| CoronaError::Config(format!("URL missing scheme '{label}'")))?;
        let allowed = if https_only { scheme == "https" } else { scheme == "https" || scheme == "http" };
        if !allowed {
            let expected = if https_only { "https" } else { "http or https" };
            return Err(CoronaError::Config(format!("URL must use {expected} scheme: '{label}'")));
        }
        let authority = uri.authority().ok_or_else(|| CoronaError::Config(format!("URL missing host '{label}'")))?;
        if authority.as_str().contains('@') {
            return Err(CoronaError::Config(format!("URL must not contain userinfo '{label}'")));
        }
        let host = authority.host().to_ascii_lowercase();
        if host.is_empty() {
            return Err(CoronaError::Config(format!("URL missing host '{label}'")));
        }
        let port = match authority.as_str().strip_prefix(authority.host()) {
            Some("") => {
                if scheme == "https" {
                    443
                } else {
                    80
                }
            }
            Some(rest) => {
                let raw_port =
                    rest.strip_prefix(':').ok_or_else(|| CoronaError::Config(format!("invalid URL '{label}'")))?;
                let parsed = raw_port
                    .parse::<u16>()
                    .map_err(|_| CoronaError::Config(format!("invalid port in URL '{label}'")))?;
                if parsed == 0 {
                    return Err(CoronaError::Config(format!("invalid port in URL '{label}'")));
                }
                parsed
            }
            None => return Err(CoronaError::Config(format!("invalid URL '{label}'"))),
        };
        Ok(Self { scheme, host, port })
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
    }
}

/// HTTP response; 4xx/5xx are returned instead of raising errors (redirects are rejected).
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub trait HttpClient {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, CoronaError>;
}

#[derive(Debug, Clone)]
pub struct UreqHttp {
    agent: ureq::Agent,
}

impl UreqHttp {
    /// Creates an HTTP client that enforces HTTPS-only requests and disables redirects.
    pub fn new(ca_bundle: &str) -> Result<Self, CoronaError> {
        Self::build(ca_bundle, true)
    }

    /// Creates an HTTP client with explicit `https_only` control for local mock API tests.
    ///
    /// Available only in `test` or debug builds so release builds always enforce HTTPS.
    #[cfg(any(test, debug_assertions))]
    pub fn with_https_only(ca_bundle: &str, https_only: bool) -> Result<Self, CoronaError> {
        Self::build(ca_bundle, https_only)
    }

    fn build(ca_bundle: &str, https_only: bool) -> Result<Self, CoronaError> {
        let root_certs = if ca_bundle.trim().is_empty() {
            RootCerts::WebPki
        } else {
            let mut certs: Vec<Certificate<'static>> = Vec::new();
            if let Ok(sys) = File::open("/etc/ssl/certs/ca-certificates.crt") {
                let mut reader = BufReader::new(sys);
                for c in rustls_pemfile::certs(&mut reader).flatten() {
                    certs.push(Certificate::from_der(c.as_ref()).to_owned());
                }
            }
            let file = File::open(ca_bundle)
                .map_err(|e| CoronaError::Config(format!("cannot open ACME_CA_BUNDLE '{ca_bundle}': {e}")))?;
            let mut reader = BufReader::new(file);
            for cert_res in rustls_pemfile::certs(&mut reader) {
                let cert = cert_res.map_err(|e| CoronaError::Config(format!("invalid PEM in ACME_CA_BUNDLE: {e}")))?;
                certs.push(Certificate::from_der(cert.as_ref()).to_owned());
            }
            RootCerts::new_with_certs(&certs)
        };

        #[allow(deprecated)]
        let provider = Arc::new(ring::default_provider());
        let tls_cfg = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider)
            .root_certs(root_certs)
            .build();

        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .https_only(https_only)
            .max_redirects(0)
            .user_agent(USER_AGENT)
            .tls_config(tls_cfg)
            .build();

        Ok(Self { agent: config.into() })
    }
}

impl HttpClient for UreqHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, CoronaError> {
        let url_label = sanitize_log(url, LOG_FIELD_MAX);
        let mut resp = match method {
            "GET" => {
                let mut req = self.agent.get(url);
                for &(k, v) in headers {
                    req = req.header(k, v);
                }
                req.call()
            }
            "HEAD" => {
                let mut req = self.agent.head(url);
                for &(k, v) in headers {
                    req = req.header(k, v);
                }
                req.call()
            }
            "DELETE" => {
                let mut req = self.agent.delete(url);
                for &(k, v) in headers {
                    req = req.header(k, v);
                }
                req.call()
            }
            "POST" => {
                let mut req = self.agent.post(url);
                for &(k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(&[]))
            }
            other => {
                return Err(CoronaError::Transport(format!("unsupported HTTP method: {other}")));
            }
        }
        .map_err(|e| CoronaError::Transport(format!("{method} {url_label}: {e}")))?;

        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(CoronaError::Transport(format!("{method} {url_label}: redirect not followed (HTTP {status})")));
        }
        let mut out_headers = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Ok(s) = val.to_str() {
                out_headers.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }
        let bytes = if method == "HEAD" {
            Vec::new()
        } else {
            resp.body_mut()
                .read_to_vec()
                .map_err(|e| CoronaError::Transport(format!("reading {method} {url_label} body: {e}")))?
        };
        Ok(HttpResponse { status, headers: out_headers, body: bytes })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    #[test]
    fn ureq_default_rejects_plain_http() {
        let client = UreqHttp::new("").unwrap();
        let err = client.request("GET", "http://127.0.0.1:1/dir", None, &[]).unwrap_err();
        assert!(matches!(err, CoronaError::Transport(_)));
    }

    #[test]
    fn ureq_does_not_follow_redirects() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&target_hits);
        let _target_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = target.accept() {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let redirector = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redirector.local_addr().unwrap();
        let redir_thread = thread::spawn(move || {
            let (mut stream, _) = redirector.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/stop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let client = UreqHttp::with_https_only("", false).unwrap();
        let err = client.request("GET", &format!("http://{redir_addr}/dir"), None, &[]).unwrap_err();
        redir_thread.join().unwrap();

        assert!(err.to_string().contains("redirect not followed"), "unexpected error: {err}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ureq_with_https_only_false_allows_local_http_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong").unwrap();
        });

        let client = UreqHttp::with_https_only("", false).unwrap();
        let resp = client.request("GET", &format!("http://{addr}/ping"), None, &[]).unwrap();
        handle.join().unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"pong");
    }
}
