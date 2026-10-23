//! Chrome 指纹的 BoringSSL 配置（仅 `impersonate` feature）。
//!
//! 设计：docs/m1_implementation_plan.md §3.2。要点：
//! - `SslContextBuilder`（ctx 级）与 `SslRef`（每连接）的 API 不能混用。
//! - `add_application_settings` 的参数是 **ALPN 协议名**，不是 H2 settings payload。
//! - 用 `SslConnector::bare_builder`：`builder()` 会自动加载宿主默认根路径，
//!   与「不映射系统根、由 webpki-root-certs/用户 ca 决定」的策略冲突。

use serde::Deserialize;
use std::sync::{Arc, Mutex};

use btls::pkey::PKey;
use btls::pkcs12::Pkcs12;
use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslConnector, SslMethod,
    SslSession, SslSessionCacheMode, SslVerifyMode,
};
use btls::x509::store::X509StoreBuilder;
use btls::x509::{X509VerifyError, X509};

use crate::runtime::emit_event;
use crate::socket::ProxyConfig;
use crate::types::{NET_EVENT_H2_KEYLOG, NET_EVENT_KEYLOG};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsProfile {
    pub schema_version: u32,
    pub id: String,
    pub browser: String,
    pub version: String,
    pub platform: String,
    pub tls: TlsProfileTls,
    /// H2 指纹与引擎配置。旧 profile 可以没有（只走 H1）；H2 连接时会明确报错。
    #[serde(default)]
    pub http2: Option<Http2Profile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Http2Setting {
    pub id: u16,
    pub value: u32,
}

/// H2 首帧/头序配置；映射见 docs/m2_implementation_plan.md §2.2。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Http2Profile {
    pub settings: Vec<Http2Setting>,
    pub settings_order: Vec<u16>,
    /// **增量**语义：写进 WINDOW_UPDATE 帧的值（不是目标窗口）。
    pub window_update: u32,
    pub pseudo_header_order: Vec<String>,
    #[serde(default)]
    pub header_order: Vec<String>,
    #[serde(default)]
    pub priority_frames: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsProfileTls {
    pub alpn: Vec<String>,
    pub alps: AlpsProfile,
    pub cipher_list: String,
    pub curves_list: String,
    pub sigalgs_list: String,
    #[serde(default)]
    pub key_shares: Option<String>,
    #[serde(default)]
    pub certificate_compression: Vec<String>,
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlpsProfile {
    pub protocol: String,
    pub settings_payload: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TlsOptions {
    pub reject_unauthorized: bool,
    /// PEM CA 列表；非空时**只**信任这些（Node 的 `ca` 语义）
    pub ca: Vec<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    /// base64(DER PKCS#12)
    pub pfx: Option<String>,
    pub passphrase: Option<String>,
    pub keylog: bool,
    /// 只 offer http/1.1（不发 ALPS）
    pub force_http1: bool,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            reject_unauthorized: true,
            ca: Vec::new(),
            cert: None,
            key: None,
            pfx: None,
            passphrase: None,
            keylog: false,
            force_http1: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ProxyKind {
    Http,
    Https,
    Socks5,
    Socks4,
}

fn default_true() -> bool {
    true
}

/// https 代理这一跳的 TLS 配置（外层用 rustls + SecureContext，源站仍用 btls）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyTlsJson {
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default = "default_true")]
    reject_unauthorized: bool,
    #[serde(default)]
    secure_context_id: Option<u32>,
}

/// JS → native 的代理描述（**不复用** `ProxyConfig`：它不是 serde，且 `https` 嵌套在 M1 不支持）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyJson {
    k: ProxyKind,
    host: String,
    port: u16,
    #[serde(default)]
    authorization: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    tls: Option<ProxyTlsJson>,
}

/// 解析代理 JSON；`None`/空串表示直连。`https` 代理明确报不支持（不回退到 rustls）。
pub fn parse_proxy(json: Option<&str>) -> Result<Option<ProxyConfig>, String> {
    let Some(text) = json.filter(|t| !t.trim().is_empty()) else {
        return Ok(None);
    };
    let parsed: ProxyJson =
        serde_json::from_str(text).map_err(|e| format!("invalid proxy json: {e}"))?;
    if parsed.host.is_empty() || parsed.port == 0 {
        return Err("proxy host/port must not be empty".to_string());
    }
    Ok(Some(match parsed.k {
        ProxyKind::Http => ProxyConfig::HttpConnect {
            host: parsed.host,
            port: parsed.port,
            authorization: parsed.authorization,
        },
        ProxyKind::Https => {
            let tls = parsed
                .tls
                .ok_or_else(|| "https proxy requires a tls object".to_string())?;
            ProxyConfig::HttpsConnect {
                host: parsed.host.clone(),
                port: parsed.port,
                authorization: parsed.authorization,
                tls: crate::socket::ProxyTlsConfig {
                    server_name: tls.server_name.unwrap_or_else(|| parsed.host.clone()),
                    reject_unauthorized: tls.reject_unauthorized,
                    secure_context_id: tls.secure_context_id,
                },
            }
        }
        ProxyKind::Socks5 => ProxyConfig::Socks5 {
            host: parsed.host,
            port: parsed.port,
            username: parsed.username,
            password: parsed.password,
        },
        ProxyKind::Socks4 => ProxyConfig::Socks4 {
            host: parsed.host,
            port: parsed.port,
            user_id: parsed.user_id,
        },
    }))
}

fn ssl_err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub fn parse_profile(json: &str) -> Result<TlsProfile, String> {
    let profile: TlsProfile =
        serde_json::from_str(json).map_err(|e| format!("invalid profile json: {e}"))?;
    validate_profile(&profile)?;
    Ok(profile)
}

fn validate_profile(profile: &TlsProfile) -> Result<(), String> {
    if profile.schema_version != 1 {
        return Err(format!(
            "unsupported profile schemaVersion: {}",
            profile.schema_version
        ));
    }
    if profile.browser != "chrome" {
        return Err(format!("unsupported profile browser: {}", profile.browser));
    }
    if !profile.tls.alpn.iter().any(|p| p == "http/1.1") {
        return Err("profile tls.alpn must include http/1.1".to_string());
    }
    for (name, value) in [
        ("cipherList", &profile.tls.cipher_list),
        ("curvesList", &profile.tls.curves_list),
        ("sigalgsList", &profile.tls.sigalgs_list),
    ] {
        if value.trim().is_empty() {
            return Err(format!("profile tls.{name} must not be empty"));
        }
    }
    if profile.tls.alps.protocol != "h2" {
        return Err(format!(
            "unsupported ALPS protocol: {}",
            profile.tls.alps.protocol
        ));
    }
    for alg in &profile.tls.certificate_compression {
        if alg != "brotli" {
            return Err(format!("unsupported certificate compression algorithm: {alg}"));
        }
    }
    if let Some(http2) = &profile.http2 {
        validate_http2(http2, &profile.tls.alps)?;
    }
    Ok(())
}

const KNOWN_H2_SETTING_IDS: [u16; 8] = [1, 2, 3, 4, 5, 6, 8, 9];
const H2_PSEUDO_ORDER: [&str; 4] = [":method", ":authority", ":scheme", ":path"];

fn validate_http2(http2: &Http2Profile, alps: &AlpsProfile) -> Result<(), String> {
    if http2.settings.is_empty() {
        return Err("profile http2.settings must not be empty".to_string());
    }
    let mut ids: Vec<u16> = Vec::with_capacity(http2.settings.len());
    for setting in &http2.settings {
        if !KNOWN_H2_SETTING_IDS.contains(&setting.id) {
            return Err(format!("unsupported http2 setting id: {}", setting.id));
        }
        if matches!(setting.id, 2 | 8 | 9) && setting.value > 1 {
            return Err(format!("http2 setting {} must be 0 or 1", setting.id));
        }
        if ids.contains(&setting.id) {
            return Err(format!("duplicate http2 setting id: {}", setting.id));
        }
        ids.push(setting.id);
    }
    if http2.settings_order.len() != ids.len() {
        return Err("profile http2.settingsOrder must list every setting once".to_string());
    }
    for (index, id) in http2.settings_order.iter().enumerate() {
        if !ids.contains(id) {
            return Err(format!(
                "profile http2.settingsOrder references missing setting {id}"
            ));
        }
        if http2.settings_order[..index].contains(id) {
            return Err("profile http2.settingsOrder contains duplicates".to_string());
        }
    }
    let actual: Vec<&str> = http2
        .pseudo_header_order
        .iter()
        .map(String::as_str)
        .collect();
    if actual != H2_PSEUDO_ORDER {
        return Err(format!(
            "profile http2.pseudoHeaderOrder must be exactly {}",
            H2_PSEUDO_ORDER.join(",")
        ));
    }
    if http2.window_update == 0 {
        return Err("profile http2.windowUpdate must be greater than 0".to_string());
    }
    for name in &http2.header_order {
        if name.is_empty()
            || *name != name.to_ascii_lowercase()
            || name.starts_with(':')
            || name.contains('\r')
            || name.contains('\n')
        {
            return Err(format!("invalid http2.headerOrder entry: {name}"));
        }
    }

    // ALPS 的 settingsPayload 与 H2 SETTINGS 必须是同一份数据（设计 §6.1）。
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&alps.settings_payload)
        .map_err(|e| format!("invalid tls.alps.settingsPayload base64: {e}"))?;
    let mut wire = Vec::with_capacity(http2.settings.len() * 6);
    for setting in &http2.settings {
        wire.extend_from_slice(&setting.id.to_be_bytes());
        wire.extend_from_slice(&setting.value.to_be_bytes());
    }
    if decoded != wire {
        return Err(
            "profile tls.alps.settingsPayload must match the http2.settings bytes".to_string(),
        );
    }
    Ok(())
}

pub fn parse_options(json: Option<&str>) -> Result<TlsOptions, String> {
    match json {
        None => Ok(TlsOptions::default()),
        Some(text) if text.trim().is_empty() => Ok(TlsOptions::default()),
        Some(text) => serde_json::from_str(text).map_err(|e| format!("invalid tls options json: {e}")),
    }
}

/// BoringSSL 的 X509 校验结果 → Node 风格的 `err.code`。
///
/// 注意 `SELF_SIGNED_CERT_IN_CHAIN` 与 `DEPTH_ZERO_SELF_SIGNED_CERT` 是两个不同的结果。
pub fn map_verify_error(result: X509VerifyError) -> &'static str {
    if result == X509VerifyError::SELF_SIGNED_CERT_IN_CHAIN {
        "SELF_SIGNED_CERT_IN_CHAIN"
    } else if result == X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT {
        "DEPTH_ZERO_SELF_SIGNED_CERT"
    } else if result == X509VerifyError::CERT_HAS_EXPIRED {
        "CERT_HAS_EXPIRED"
    } else if result == X509VerifyError::UNABLE_TO_VERIFY_LEAF_SIGNATURE {
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
    } else if result == X509VerifyError::UNABLE_TO_GET_ISSUER_CERT {
        "UNABLE_TO_GET_ISSUER_CERT"
    } else if result == X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY {
        "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
    } else if result == X509VerifyError::HOSTNAME_MISMATCH {
        "ERR_TLS_CERT_ALTNAME_INVALID"
    } else {
        "CERT_REJECTED"
    }
}

/// 把捕获到的失败映射成 node 的 `err.code`（含 OpenSSL 的最终码收敛）。
///
/// BoringSSL 在「叶的签发者找不到」时只报 20；OpenSSL/node 会把它收敛成最终的 21
/// （实测 `openssl s_client`：先打印 num=20，最后 `Verify return code: 21`）。
/// 深度 0 = 失败发生在叶层；链上更高层失败（如中间证书缺签发者）OpenSSL 保持 20。
pub fn map_verify_failure(capture: &TlsCapture) -> Option<&'static str> {
    let (error, depth) = capture.failure?;
    if error == X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY && depth == 0 {
        Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE")
    } else {
        Some(map_verify_error(error))
    }
}

/// ALPN 的线缆形态：每个协议 1 字节长度 + 内容。
fn alpn_wire(profile: &TlsProfile, force_http1: bool) -> Result<Vec<u8>, String> {
    let protos: Vec<&str> = profile
        .tls
        .alpn
        .iter()
        .map(String::as_str)
        .filter(|p| !force_http1 || *p == "http/1.1")
        .collect();
    if !protos.contains(&"http/1.1") {
        return Err("profile tls.alpn must include http/1.1".to_string());
    }
    let mut out = Vec::new();
    for proto in protos {
        if proto.len() > 255 {
            return Err(format!("ALPN protocol too long: {proto}"));
        }
        out.push(proto.len() as u8);
        out.extend_from_slice(proto.as_bytes());
    }
    Ok(out)
}

/// Chrome 150 的 0x1b payload 只含 brotli（alg=2）；客户端只需要能解压。
struct BrotliDecompressor;

impl CertificateCompressor for BrotliDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: std::io::Write>(
        &self,
        input: &[u8],
        output: &mut W,
    ) -> std::io::Result<()> {
        let mut reader = brotli_decompressor::Decompressor::new(input, 4096);
        std::io::copy(&mut reader, output)?;
        Ok(())
    }
}

fn add_user_cas(store: &mut X509StoreBuilder, cas: &[String]) -> Result<(), String> {
    for pem in cas {
        for cert in X509::stack_from_pem(pem.as_bytes()).map_err(ssl_err)? {
            store.add_cert(cert).map_err(ssl_err)?;
        }
    }
    Ok(())
}

fn add_bundled_roots(store: &mut X509StoreBuilder) -> Result<(), String> {
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        store
            .add_cert(X509::from_der(der.as_ref()).map_err(ssl_err)?)
            .map_err(ssl_err)?;
    }
    Ok(())
}

/// 构建一条 Chrome profile 的客户端 SSL 对象。握手由调用方（tokio-btls）完成。
/// keylog 行的投递目标。**两个通道共用 `emit_event(id, ..)`，但事件号不共享一套枚举**：
/// socket 侧是 `NET_EVENT_KEYLOG = 10`，session 侧是 `NET_EVENT_H2_KEYLOG = 28`。
/// 用错号的表现是「JS 一行都收不到」——H2 的 keylog 就是这么静默失效的（#61）：
/// 同一个 `id` 在两条通道上都是合法编号，发错通道只会落进 JS 的
/// `default: unhandled session event` 分支。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeylogSink {
    Socket,
    Session,
}

impl KeylogSink {
    fn event(self) -> std::os::raw::c_int {
        match self {
            KeylogSink::Socket => NET_EVENT_KEYLOG,
            KeylogSink::Session => NET_EVENT_H2_KEYLOG,
        }
    }
}

/// 握手期间捕获的 TLS 结果：验证成功时是已验证链（DER，叶在前）；失败时是错误码 + 深度；
/// `session` 是 BoringSSL 通过 new-session 回调交付的**票据 session**。
///
/// 为什么还要深度：BoringSSL 对「叶的签发者找不到」只报 20
/// （UNABLE_TO_GET_ISSUER_CERT_LOCALLY），而 node/OpenSSL 的**最终**码是 21
/// （UNABLE_TO_VERIFY_LEAF_SIGNATURE，实测 `openssl s_client` 先打印 20 再以 21 收尾）；
/// 链上更高层失败时 OpenSSL 保持 20。深度是这个区分的唯一可靠依据。
///
/// 为什么 session 不能从 `SSL_get_session` 拿：TLS 1.3 的 NewSessionTicket 到达后，
/// BoringSSL 只把新 session 交给 `new_session_cb`，不写回 `SSL_get_session`
/// （`tls13_client.cc::tls13_process_new_session_ticket`），所以必须装回调捕获。
#[derive(Default)]
pub struct TlsCapture {
    pub chain: Option<Vec<Vec<u8>>>,
    pub failure: Option<(X509VerifyError, u32)>,
    pub session: Option<SslSession>,
}

pub type TlsCaptureSink = Arc<Mutex<TlsCapture>>;

/// 会话 DER 的落点：握手回调写入（票据到达后覆盖），FFI 的 getSession 读取。
pub type SessionSink = Arc<Mutex<Option<Vec<u8>>>>;

pub fn build_ssl(
    profile: &TlsProfile,
    opts: &TlsOptions,
    server_name: &str,
    socket_id: u32,
    keylog_sink: KeylogSink,
    verification: Option<TlsCaptureSink>,
    session_out: Option<SessionSink>,
) -> Result<Ssl, String> {
    let force_http1 = opts.force_http1;
    let mut builder = SslConnector::bare_builder(SslMethod::tls()).map_err(ssl_err)?;

    builder
        .set_alpn_protos(&alpn_wire(profile, force_http1)?)
        .map_err(ssl_err)?;
    // TLS1.3 的套件顺序由 BoringSSL 固定；这里只设 TLS1.2 及以下
    builder
        .set_cipher_list(&profile.tls.cipher_list)
        .map_err(ssl_err)?;
    builder
        .set_curves_list(&profile.tls.curves_list)
        .map_err(ssl_err)?;
    builder
        .set_sigalgs_list(&profile.tls.sigalgs_list)
        .map_err(ssl_err)?;
    builder.set_grease_enabled(profile.tls.grease);
    builder.set_permute_extensions(profile.tls.permute_extensions);
    if profile.tls.ocsp_stapling {
        builder.enable_ocsp_stapling();
    }
    if profile.tls.signed_cert_timestamps {
        builder.enable_signed_cert_timestamps();
    }
    if profile.tls.certificate_compression.iter().any(|a| a == "brotli") {
        builder
            .add_certificate_compression_algorithm(BrotliDecompressor)
            .map_err(ssl_err)?;
    }

    let mut store = X509StoreBuilder::new().map_err(ssl_err)?;
    if opts.ca.is_empty() {
        add_bundled_roots(&mut store)?;
    } else {
        add_user_cas(&mut store, &opts.ca)?;
    }

    if let Some(cert_pem) = &opts.cert {
        let cert = X509::from_pem(cert_pem.as_bytes()).map_err(ssl_err)?;
        builder.set_certificate(&cert).map_err(ssl_err)?;
    }
    if let Some(key_pem) = &opts.key {
        let key = PKey::private_key_from_pem(key_pem.as_bytes()).map_err(ssl_err)?;
        builder.set_private_key(&key).map_err(ssl_err)?;
    }
    if let Some(pfx_b64) = &opts.pfx {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(pfx_b64)
            .map_err(|e| format!("invalid pfx base64: {e}"))?;
        let parsed = Pkcs12::from_der(&der)
            .map_err(ssl_err)?
            .parse2(opts.passphrase.as_deref().unwrap_or(""))
            .map_err(ssl_err)?;
        if let Some(key) = parsed.pkey {
            builder.set_private_key(&key).map_err(ssl_err)?;
        }
        if let Some(cert) = parsed.cert {
            builder.set_certificate(&cert).map_err(ssl_err)?;
        }
        if let Some(cas) = parsed.ca {
            for cert in cas {
                store.add_cert(cert).map_err(ssl_err)?;
            }
        }
    }

    builder.set_cert_store(store.build());
    // BoringSSL 客户端的默认缓存模式是 SERVER（`internal.h` 的 `session_cache_mode` 初值），
    // 于是 TLS1.3 的 NewSessionTicket 既不回调也不入缓存 —— node 的 getSession/isSessionReused
    // 语义要求客户端模式。NO_INTERNAL：不要一份我们无法管理的进程内缓存，session 只经
    // new-session 回调交给上层。
    builder.set_session_cache_mode(
        SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL,
    );
    builder.set_verify(if opts.reject_unauthorized {
        SslVerifyMode::PEER
    } else {
        SslVerifyMode::NONE
    });

    // node 的 `getPeerCertificate(true)` 用**已验证链**：服务端只发叶证书时也会用信任库
    // 补齐根（实测四种组合：发叶/发全链 × rejectUnauthorized true/false，node 都给叶→根；
    // 验证失败时才退回对端下发的链）。BoringSSL 没有 SSL_get0_verified_chain，但验证回调
    // 里的 X509_STORE_CTX 就有这条链：自己跑 verify_cert() 再取 chain()。
    //
    // BoringSSL 在 SSL_VERIFY_NONE 下**也会**调用这个回调（verify_ret <= 0 只是非致命，
    // 见 ssl_x509.cc 的 session_verify_cert_chain），所以 rejectUnauthorized:false 时同样
    // 能补齐根。返回值必须等于默认实现的结果，否则会改变握手失败语义。
    let session_sink = verification.clone();
    if let Some(sink) = verification {
        builder.set_cert_verify_callback(move |ctx| {
            let verified = ctx.verify_cert().unwrap_or(false);
            let mut capture = match sink.lock() {
                Ok(capture) => capture,
                Err(_) => return verified,
            };
            if verified {
                if let Some(chain) = ctx.chain() {
                    let ders: Vec<Vec<u8>> = chain
                        .iter()
                        .filter_map(|cert| cert.to_der().ok())
                        .collect();
                    if !ders.is_empty() {
                        capture.chain = Some(ders);
                    }
                }
            } else if let Some(error) = ctx.verify_result().err() {
                capture.failure = Some((error, ctx.error_depth()));
            }
            verified
        });
    }

    if let Some(sink) = session_sink {
        builder.set_new_session_callback(move |_, session| {
            if let Some(out) = &session_out {
                if let Ok(der) = session.to_der() {
                    if let Ok(mut slot) = out.lock() {
                        *slot = Some(der);
                    }
                }
            }
            if let Ok(mut capture) = sink.lock() {
                capture.session = Some(session);
            }
        });
    }

    if opts.keylog {
        let keylog_event = keylog_sink.event();
        builder.set_keylog_callback(move |_ssl, line| {
            emit_event(socket_id, keylog_event, line.as_bytes());
        });
    }

    let connector = builder.build();
    let mut config = connector.configure().map_err(ssl_err)?;
    if !opts.reject_unauthorized {
        config.set_verify_hostname(false);
    }
    let mut ssl = config.into_ssl(server_name).map_err(ssl_err)?;

    ssl.set_alps_use_new_codepoint(true);
    // ⚠️ 参数是 ALPN 协议名（BoringSSL 的 settings 参数被 btls 固定为 null）
    if !force_http1 {
        ssl.add_application_settings(b"h2").map_err(ssl_err)?;
    }
    ssl.set_enable_ech_grease(profile.tls.ech_grease);
    Ok(ssl)
}
