//! `impersonate` feature 的 profile 解析与 SSL 构造测试（M1 Task 3）。

#![cfg(feature = "impersonate")]

use btls::x509::X509VerifyError;

use rust_c_net::impersonate::{build_ssl, map_verify_error, parse_options, parse_profile};

const PROFILE_JSON: &str = include_str!("./fixtures/chrome_profile.json");

#[test]
fn parses_the_builtin_profile() {
    let profile = parse_profile(PROFILE_JSON).expect("profile should parse");
    assert_eq!(profile.id, "chrome");
    assert_eq!(profile.tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(profile.tls.certificate_compression, vec!["brotli"]);
}

#[test]
fn rejects_alpn_without_http11() {
    let json = PROFILE_JSON.replace("\"alpn\": [\"h2\", \"http/1.1\"]", "\"alpn\": [\"h2\"]");
    let err = parse_profile(&json).expect_err("must reject h2-only ALPN");
    assert!(err.contains("http/1.1"), "unexpected error: {err}");
}

#[test]
fn rejects_unsupported_certificate_compression() {
    let json = PROFILE_JSON.replace("\"certificateCompression\": [\"brotli\"]", "\"certificateCompression\": [\"zstd\"]");
    let err = parse_profile(&json).expect_err("must reject unsupported compression");
    assert!(err.contains("compression"), "unexpected error: {err}");
}

#[test]
fn maps_verify_results_to_node_codes() {
    assert_eq!(
        map_verify_error(X509VerifyError::SELF_SIGNED_CERT_IN_CHAIN),
        "SELF_SIGNED_CERT_IN_CHAIN"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT),
        "DEPTH_ZERO_SELF_SIGNED_CERT"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::CERT_HAS_EXPIRED),
        "CERT_HAS_EXPIRED"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::HOSTNAME_MISMATCH),
        "ERR_TLS_CERT_ALTNAME_INVALID"
    );
}

#[test]
fn builds_ssl_for_the_chrome_profile() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let opts = parse_options(None).unwrap();
    build_ssl(&profile, &opts, "example.com", 1).expect("build_ssl should accept the profile");

    let mut no_verify = opts.clone();
    no_verify.reject_unauthorized = false;
    build_ssl(&profile, &no_verify, "example.com", 1).expect("rejectUnauthorized=false should build");

    let mut h1_only = opts.clone();
    h1_only.force_http1 = true;
    build_ssl(&profile, &h1_only, "example.com", 1).expect("force_http1 should build");
}

#[test]
fn surfaces_invalid_fingerprint_values() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.force_http1 = false;

    let mut broken = profile.clone();
    broken.tls.cipher_list = "NOT-A-CIPHER".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1).is_err(),
        "invalid cipher list must fail"
    );

    let mut broken = profile;
    broken.tls.curves_list = "NOT-A-CURVE".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1).is_err(),
        "invalid curves list must fail"
    );
}
