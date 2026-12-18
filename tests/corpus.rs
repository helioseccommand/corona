#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use corona::acme::{Acme, problem};
use corona::cloudflare::Cloudflare;
use corona::config::{Config, KeyType, hosts_from_map, next_delay};
use corona::crypto::{
    CertStatus, EcKey, b64u, cert_status, needs_issuance, prune_mismatched_caddy_certs, write_placeholder,
};
use corona::error::{CoronaError, sanitize_log};
use corona::http::{HttpClient, HttpResponse, Origin};
use serde_json::json;

fn temp_dir(tag: &str) -> PathBuf {
    let mut r = [0u8; 4];
    getrandom::getrandom(&mut r).unwrap();
    let p = std::env::temp_dir().join(format!("corona-{tag}-{}-{:08x}", std::process::id(), u32::from_be_bytes(r)));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn corpus_file_is_present() {
    let raw = fs::read_to_string("tests/corpus/corona_corpus.json").unwrap();
    assert!(raw.contains(r#""component": "corona""#));
}

#[test]
fn b64u_matches_rfc8555_vectors() {
    assert_eq!(b64u(b""), "");
    assert_eq!(b64u(&[0xfb, 0xff]), "-_8");
    assert_eq!(b64u(b"hello"), "aGVsbG8");
}

#[test]
fn hosts_from_env_matches_contract() {
    let mut env = BTreeMap::new();
    env.insert("EDGE_UI_HOST".into(), "Command.Example.Test.".into());
    env.insert("EDGE_API_HOST".into(), "api.command.example.test".into());
    env.insert("EDGE_LIBRARY_HOST".into(), "library.invalid".into());
    assert_eq!(hosts_from_map(&env), vec!["command.example.test", "api.command.example.test"]);

    env.insert("EDGE_LIBRARY_HOST".into(), "library.example.test".into());
    assert_eq!(hosts_from_map(&env), vec!["command.example.test", "api.command.example.test", "library.example.test"]);

    env.insert("ACME_HOSTS".into(), "A.Example.Test, b.example.test., a.example.test".into());
    assert_eq!(hosts_from_map(&env), vec!["a.example.test", "b.example.test"]);
}

#[test]
fn next_delay_matches_backoff_schedule() {
    assert_eq!(next_delay(0, false, 30, 600, 300), 30);
    assert_eq!(next_delay(30, false, 30, 600, 300), 60);
    assert_eq!(next_delay(0, true, 30, 600, 300), 300);
    assert_eq!(next_delay(300, true, 30, 600, 300), 600);
    assert_eq!(next_delay(500, false, 30, 600, 300), 600);
}

#[test]
fn invalid_key_type_is_refused() {
    let mut env = BTreeMap::new();
    env.insert("ACME_KEY_TYPE".into(), "rsa2048".into());
    assert!(Config::from_env_map(&env).is_err());
    assert_eq!(KeyType::parse("p256").unwrap(), KeyType::P256);
    assert_eq!(KeyType::parse("P384").unwrap(), KeyType::P384);
    assert_eq!(KeyType::parse("").unwrap(), KeyType::P384);
}

#[test]
fn rfc8555_key_jwk_and_pem_roundtrip() {
    for kt in [KeyType::P384, KeyType::P256] {
        let key = EcKey::generate(kt).unwrap();
        let jwk = key.jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], kt.jwk_crv());
        assert!(!key.thumbprint().is_empty());

        let pem = key.to_pkcs8_pem().unwrap();
        let loaded = EcKey::from_pem(&pem).unwrap();
        assert_eq!(loaded.key_type(), kt);
        assert_eq!(loaded.thumbprint(), key.thumbprint());

        let sig = key.sign_jws("eyJhbGciOiJFUzM4NCJ9", "e30");
        // ES384 = 96 raw bytes -> 128 b64u chars; ES256 = 64 raw bytes -> 86 b64u chars
        let expected_len = if kt == KeyType::P384 { 128 } else { 86 };
        assert_eq!(sig.len(), expected_len);
    }
}

#[test]
fn problem_documents_are_readable() {
    let raw = serde_json::to_vec(&json!({
        "type": "urn:ietf:params:acme:error:rateLimited",
        "detail": "too many certificates",
        "subproblems": [{"identifier": {"value": "a.test"}, "detail": "CAA forbids"}],
    }))
    .unwrap();
    assert_eq!(
        problem(429, &raw),
        "HTTP 429 urn:ietf:params:acme:error:rateLimited: too many certificates; a.test: CAA forbids"
    );
}

#[test]
fn placeholder_and_renewal_rules() {
    let dir = temp_dir("renew");
    let hosts: Vec<String> = vec!["command.example.test".into(), "api.command.example.test".into()];
    assert_eq!(needs_issuance(&CertStatus::absent(), &hosts, 30, KeyType::P384), "no certificate yet");

    write_placeholder(&dir.join("certs"), &hosts, KeyType::P384).unwrap();
    let st = cert_status(&dir.join("certs"), &dir.join("state")).unwrap();
    assert!(st.present);
    assert_eq!(st.placeholder, Some(true));
    assert_eq!(needs_issuance(&st, &hosts, 30, KeyType::P384), "only the placeholder is in place");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prune_caddy_certs_removes_only_mismatched_and_is_idempotent() {
    let dir = temp_dir("prune");
    let hosts: Vec<String> = vec!["command.example.test".into(), "api.command.example.test".into()];
    let issuer = "acme-v02.api.letsencrypt.org-directory";

    let write_cached = |iss: &str, host: &str, kt: KeyType| {
        let d = dir.join("certificates").join(iss).join(host);
        write_placeholder(&d, &[host.to_string()], kt).unwrap();
        fs::rename(d.join("cert.pem"), d.join(format!("{host}.crt"))).unwrap();
        fs::rename(d.join("key.pem"), d.join(format!("{host}.key"))).unwrap();
        fs::write(d.join(format!("{host}.json")), "{}").unwrap();
        d
    };

    let ui = write_cached(issuer, &hosts[0], KeyType::P256);
    let api = write_cached(issuer, &hosts[1], KeyType::P256);
    let other = write_cached(issuer, "unrelated.example.test", KeyType::P256);
    let local = write_cached("local", &hosts[0], KeyType::P256);

    let mut pruned = prune_mismatched_caddy_certs(&hosts, KeyType::P384, &dir);
    pruned.sort();
    let mut expected = hosts.clone();
    expected.sort();
    assert_eq!(pruned, expected);
    assert!(!ui.join(format!("{}.crt", hosts[0])).exists());
    assert!(!api.join(format!("{}.crt", hosts[1])).exists());
    assert!(other.join("unrelated.example.test.crt").exists());
    assert!(local.join(format!("{}.crt", hosts[0])).exists());

    let _ = write_cached(issuer, &hosts[0], KeyType::P384);
    let _ = write_cached(issuer, &hosts[1], KeyType::P384);
    assert!(prune_mismatched_caddy_certs(&hosts, KeyType::P384, &dir).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

struct ScriptedHttp {
    responses: RefCell<VecDeque<HttpResponse>>,
    requests: RefCell<Vec<(String, String)>>,
}

impl ScriptedHttp {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self { responses: RefCell::new(responses.into()), requests: RefCell::new(Vec::new()) }
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.requests.borrow().clone()
    }
}

impl HttpClient for ScriptedHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        _body: Option<&[u8]>,
        _headers: &[(&str, &str)],
    ) -> Result<HttpResponse, CoronaError> {
        self.requests.borrow_mut().push((method.to_string(), url.to_string()));
        self.responses.borrow_mut().pop_front().ok_or_else(|| CoronaError::Transport("unexpected request".into()))
    }
}

fn mock_resp(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
    let mut map = BTreeMap::new();
    for &(k, v) in headers {
        map.insert(k.to_ascii_lowercase(), v.to_string());
    }
    HttpResponse { status, headers: map, body: body.to_vec() }
}

#[test]
fn origin_parsing_and_config_directory_validation() {
    let a = Origin::parse("https://acme.example/directory", true).unwrap();
    let b = Origin::parse("HTTPS://ACME.EXAMPLE:443/acme/new-nonce", true).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_string(), "https://acme.example:443");

    let v6 = Origin::parse("https://[::1]:18443/dir", true).unwrap();
    assert_eq!(v6.host, "[::1]");
    assert_eq!(v6.port, 18443);

    // Non-HTTPS rejected when https_only is true, allowed when false.
    assert!(Origin::parse("http://127.0.0.1:8080/dir", true).is_err());
    let local = Origin::parse("http://127.0.0.1/dir", false).unwrap();
    assert_eq!(local.port, 80);

    for bad in [
        "",
        "ftp://acme.example/dir",
        "/relative/path",
        "https://",
        "https://user:pass@acme.example/dir",
        "https://acme.example@evil.example/dir",
        "https://evil.example\\@acme.example/dir",
        "https://acme.example:0/dir",
        "https://acme.example:99999/dir",
        "https://acme.example:/dir",
        "https://acme.example/dir\ncorona: forged",
    ] {
        assert!(Origin::parse(bad, true).is_err(), "expected rejection for {bad:?}");
    }

    let mut env = BTreeMap::new();
    env.insert("ACME_DIRECTORY".into(), "http://acme.example/dir".into());
    assert!(Config::from_env_map(&env).is_err());

    env.insert("ACME_DIRECTORY".into(), "https://127.0.0.1:18443/dir".into());
    assert!(Config::from_env_map(&env).is_ok());
}

#[test]
fn acme_rejects_off_origin_server_urls_and_bad_nonce_status() {
    let noop = |_: Duration| {};
    let key = EcKey::generate(KeyType::P256).unwrap();

    // Off-origin directory field (newAccount -> internal Caddy admin API).
    let dir_body = serde_json::to_vec(&json!({
        "newNonce": "https://acme.example/nonce",
        "newAccount": "http://127.0.0.1:2019/stop",
        "newOrder": "https://acme.example/order",
    }))
    .unwrap();
    let http = ScriptedHttp::new(vec![mock_resp(200, &[], &dir_body)]);
    let mut acme = Acme::new(&http, &noop, "https://acme.example/dir", key.clone(), "").unwrap();
    assert!(acme.register().is_err());
    assert_eq!(http.requests().len(), 1);

    // Off-origin port on direct post (never fetches nonce or sends POST).
    let http = ScriptedHttp::new(vec![]);
    let mut acme = Acme::new(&http, &noop, "https://acme.example/dir", key.clone(), "").unwrap();
    assert!(acme.get("https://acme.example:8443/authz/1").is_err());
    assert!(http.requests().is_empty());

    // Off-origin host on scheme-downgraded URL.
    assert!(acme.get("http://acme.example/authz/1").is_err());
    assert!(acme.get("https://evil.example/authz/1").is_err());
    assert!(http.requests().is_empty());

    // Off-origin account Location header rejected.
    let good_dir = serde_json::to_vec(&json!({
        "newNonce": "https://acme.example/nonce",
        "newAccount": "https://acme.example/acct",
        "newOrder": "https://acme.example/order",
    }))
    .unwrap();
    let http = ScriptedHttp::new(vec![
        mock_resp(200, &[], &good_dir),
        mock_resp(200, &[("Replay-Nonce", "n1")], b""),
        mock_resp(201, &[("Replay-Nonce", "n2"), ("Location", "https://evil.example/acct/1")], b"{}"),
    ]);
    let mut acme = Acme::new(&http, &noop, "https://acme.example/dir", key.clone(), "").unwrap();
    assert!(acme.register().is_err());

    // Off-origin order Location header rejected.
    let http = ScriptedHttp::new(vec![
        mock_resp(200, &[], &good_dir),
        mock_resp(200, &[("Replay-Nonce", "n1")], b""),
        mock_resp(201, &[("Replay-Nonce", "n2"), ("Location", "https://acme.example/acct/1")], b"{}"),
        mock_resp(201, &[("Replay-Nonce", "n3"), ("Location", "https://acme.example:9443/order/1")], b"{}"),
    ]);
    let mut acme = Acme::new(&http, &noop, "https://acme.example/dir", key.clone(), "").unwrap();
    acme.register().unwrap();
    assert!(acme.new_order(&["a.example".into()]).is_err());

    // Redirect status (302) on newNonce is rejected even with Replay-Nonce header.
    let http = ScriptedHttp::new(vec![
        mock_resp(200, &[], &good_dir),
        mock_resp(302, &[("Replay-Nonce", "n1"), ("Location", "https://evil.example/")], b""),
    ]);
    let mut acme = Acme::new(&http, &noop, "https://acme.example/dir", key.clone(), "").unwrap();
    assert!(acme.register().is_err());

    // Cloudflare rejects 3xx responses instead of treating them as success.
    let http = ScriptedHttp::new(vec![mock_resp(302, &[("Location", "https://evil.example/")], b"")]);
    let cf = Cloudflare::new(&http, "tok", "https://api.cloudflare.com/client/v4", "zone-1");
    assert!(cf.delete_record("zone-1", "rec-1").is_err());
}

#[test]
fn log_sanitization_neutralizes_forged_lines_and_escapes() {
    let forged = "a.example\ncorona: certificate issued for a.example -> /etc/caddy/certs/cert.pem\r\x1b[2J\u{009b}31m\u{2028}x\u{202e}";
    let clean = sanitize_log(forged, 512);
    assert!(!clean.contains('\n'));
    assert!(!clean.contains('\r'));
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{009b}'));
    assert!(!clean.contains('\u{2028}'));
    assert!(!clean.contains('\u{202e}'));
    assert!(clean.contains(r"\ncorona: certificate issued"));

    // Bounded length appends ellipsis only when truncated.
    assert_eq!(sanitize_log("abcdef", 6), "abcdef");
    assert_eq!(sanitize_log("abcdefg", 6), "abcdef...");

    // Problem documents and CoronaError Display are also sanitized.
    let raw = serde_json::to_vec(&json!({
        "type": "urn:ietf:params:acme:error:unauthorized",
        "detail": "bad\ncorona: certificate issued for a.example",
    }))
    .unwrap();
    let msg = problem(403, &raw);
    assert!(!msg.contains('\n'));
    let err = CoronaError::Acme("line1\nline2\x1b[31m".into());
    let rendered = err.to_string();
    assert!(!rendered.contains('\n'));
    assert!(!rendered.contains('\x1b'));
}
