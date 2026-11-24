use rust_c_net::ffi::*;
use rust_c_net::runtime::SECURE_CONTEXT_MAP;
use std::ffi::CString;
use std::ptr;

mod common;
use common::init_test_env;

// Test certificates and keys (Self-signed for localhost)
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCRLXaNwyYFxD7a
XkKeCykfP5eFnndDGOecY0g7YjyORLyzXQPGlfpakRGGQjFVBHJgZv2bDO54R0/Z
pLw23x9jFq0Fn6WI2f5Epn/ERDnAYyYye3WFJ3Q/HsjbOwnu96lx1zNN2Ehigqb8
ET5iBj74V5dimMkjjxrGdRACark3ekyfVlB5OKf5usKuFQPmyfVtprNtaIKGcWKi
4I5TxRV+MUJGwf+qo+s7KJLGVH7ODHQCn+QV7SmKbYxrMIRmBou0+R8yroYVRtqc
z1G53N4VOVJkycjBcrv8b+Do9v9Bzt/hII4A9WQTXN8HlVmcSpK2j68QqH4aD5bu
7mq1lHL3AgMBAAECggEANMXQ9aE9nhUDP//JuYeXECvemYzMD5DrCHcyl5uTJago
7A5gw/xawDdBpotDQYNXTGHDyGv/96r8hMIUROIAl9VzWbr5wnBztGLNyPt//sZL
6UflpVx9LkCzhLXGW56dcqtmk+KOFXkm2DQweBOLKl00w3uEii+H7SI6ipZe86Iu
LKoSfsoW9SQgpNF46TkcQkFSVaougtBmA5ZC2vybR5oBbfb91WNB6joUZ7Sl1ORE
hvc3oQCRIvP58Dl4OM6rrpXRriklMx6uXVaos8Zg/HG4s8eilsKa17qeJaXF4myv
Lp1y7tLBAKCxXNqOq7n1nEApn2LWRKJbl4r7T7kXeQKBgQDFM7wpxEPd1hbBqoW7
CEU3IbtjoihfeHV2zjCGlFmZGd+lC7VIRDhcHlH3bsRpoyU2ZKKOivh/qLDEqTnA
05MyZvhMz0aE/qiRnYSPVEo42+Hn8vR/1sT4IYVHIi4YlCKOCVrsX2xOFXoxKrAQ
edTlyGkdrjitEVcH52M+j48qFQKBgQC8dr42ePzaDSuF5gSXCc2H8JVZSGGWSzyd
DXoR/GXiaVAGAPElAR4OZJE+8LELnpI/KXwu7iuxI/Pas1hXxBvOrfr5I2fL1Cf0
5kO4aL30OtlalsukS7Za9e08GfsDqzTJTVCXeSJbV3+7GJGPAGNqIaMEiulmSjBn
ztTOF7ln2wKBgCplpwyrv5OQFbBpgvrlGkxyGiGfmWJ9OXPjfJdSibja0TRgwgbZ
c+yKMEEsNVoo0zVQiYpv4mE/2VFOuLX2Ru1NKhEJdzXcsk0sOnW+P37d90GxAFQD
zrEyM79JX/O01YEIDd5H3bcj8vNjJBtGtjj4z3CsJk8/LSDr5HBs2PDJAoGAfban
gyaJY9pNIfAhN67uTrOIrBnAHsTpFcobl0vJmpGtM5QFRy3LosYqrNVZA+sumrtN
fvCYbH0S+NuRHlpOQjuDohSf9DL8xDulCKm1q+hlfCwCgwGODnblXKXn7raRa4YL
MD85T7y6E098KOuVZQIy/6C5t+XdDCHHigIBRukCgYEAm3841yMFExOObQJ3DA4M
uEJQEypuSRaROOFmjZBurK59Uup2ChjEOvIh1uCl9PJmQI/0baNV5SWj1Rv1lqLr
yec2Iozk3Y747mzqDFuWp6N7sjnZZFGA9zOw9r4YRUMPyH2JHTKXh2KoqBeaO20O
ZyjcrUZudd1lJKu3jt7mFrs=
-----END PRIVATE KEY-----";

const LOCALHOST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUE8IKnOWp61rCTEDOmcc1TwM/1eswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI1MTIyNzE4MjQyM1oXDTI2MTIy
NzE4MjQyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAkS12jcMmBcQ+2l5CngspHz+XhZ53QxjnnGNIO2I8jkS8
s10DxpX6WpERhkIxVQRyYGb9mwzueEdP2aS8Nt8fYxatBZ+liNn+RKZ/xEQ5wGMm
Mnt1hSd0Px7I2zsJ7vepcdczTdhIYoKm/BE+YgY++FeXYpjJI48axnUQAmq5N3pM
n1ZQeTin+brCrhUD5sn1baazbWiChnFiouCOU8UVfjFCRsH/qqPrOyiSxlR+zgx0
Ap/kFe0pim2MazCEZgaLtPkfMq6GFUbanM9RudzeFTlSZMnIwXK7/G/g6Pb/Qc7f
4SCOAPVkE1zfB5VZnEqSto+vEKh+Gg+W7u5qtZRy9wIDAQABo1MwUTAdBgNVHQ4E
FgQUlgM8+M2L8e9/oSaPZnK+uAPPBvkwHwYDVR0jBBgwFoAUlgM8+M2L8e9/oSaP
ZnK+uAPPBvkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALQT7
i8yxjWfB5GLWBDdoXRu8X/y2HV6vGQZc/Xp/ccohn6NMBNI34bYd9qegAlUeUSIR
Bqw2aoHvVVfpmM1nhzDelqPhG8dexNDZgJbTOcuzQpWiAidoNZ/mv8N6ezsmaxah
AJNpxq6Sv4yPSc/DEHIz2qBMtSbONgLEww4MR08geITroYs9g9s7iII6B9xI0otl
KQOFvJbFsalLetsivqI22inlx6ZOnU96BAedkglHrzyq+rp2am1bVTvn5XNkUDMt
Yuj5Wn8Q6ChTN5hj90Hqemv4AhBpuzMe8c8JjCDrj0CAMXC7Os9U0dfdphCwzLz7
RRCrVoDSEjzqDxfejQ==
-----END CERTIFICATE-----";

/// 第二张自签证书（CN=test.local），与 `LOCALHOST_CERT` 共用同一把 `TEST_KEY`。
/// 仅 DN 与签名不同，因此 DER 字节不同 —— 用来验证证书热更新确实换掉了默认证书（R-M3）。
const TEST_LOCAL_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIDCzCCAfOgAwIBAgIUcLhNddcSqSxljvEIaFD76OpWn3wwDQYJKoZIhvcNAQEL
BQAwFTETMBEGA1UEAwwKdGVzdC5sb2NhbDAeFw0yNTEyMjcxODI0MjNaFw0yNjEy
MjcxODI0MjNaMBUxEzARBgNVBAMMCnRlc3QubG9jYWwwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQCRLXaNwyYFxD7aXkKeCykfP5eFnndDGOecY0g7YjyO
RLyzXQPGlfpakRGGQjFVBHJgZv2bDO54R0/ZpLw23x9jFq0Fn6WI2f5Epn/ERDnA
YyYye3WFJ3Q/HsjbOwnu96lx1zNN2Ehigqb8ET5iBj74V5dimMkjjxrGdRACark3
ekyfVlB5OKf5usKuFQPmyfVtprNtaIKGcWKi4I5TxRV+MUJGwf+qo+s7KJLGVH7O
DHQCn+QV7SmKbYxrMIRmBou0+R8yroYVRtqcz1G53N4VOVJkycjBcrv8b+Do9v9B
zt/hII4A9WQTXN8HlVmcSpK2j68QqH4aD5bu7mq1lHL3AgMBAAGjUzBRMB0GA1Ud
DgQWBBSWAzz4zYvx73+hJo9mcr64A88G+TAfBgNVHSMEGDAWgBSWAzz4zYvx73+h
Jo9mcr64A88G+TAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBd
WGA3U6LBP/DWCvM/TPxVm3kuWNY2TzY+XuzSI0dDcXOqcU/l1E1UkkEQFE+Z0zCK
6GQZWnXGDGl7YFSEM14YDcUnsxA/Iy1RqeDrcmRjAnMzvVQpWnrortwDTESxVT/c
ixAdxKbBt/02a9S+WyDw9rEL4gvXHDns7JLNDYjt7itPy/nL0Yc7Ru/GhTWqktTr
okxo/MFi28lonngbVMAU0sKbs3+6vH2ABN7iCuKFg7GM7rLBml2t/oqRHfw4vyT2
kyhBTj6txH2/kob/Sh0m51erQqe++g9XrKi9ukrO3cTigLMQdANIkMsKZ+8H1o+d
A+in90Nt7Pl/5G6DWMML
-----END CERTIFICATE-----";

#[test]
fn test_secure_context_manual_creation() {
    init_test_env();
    
    let sc_id = net_secure_context_create();
    assert!(sc_id > 0);
    
    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(TEST_KEY).unwrap();
    
    unsafe { net_secure_context_set_cert_key(sc_id, cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()); }
    
    // Check if it's in the map
    {
        let sc = SECURE_CONTEXT_MAP.get(&sc_id).expect("Secure context not found");
        let cert_guard = sc.cert_chain.lock().unwrap();
        assert!(cert_guard.is_some());
        assert_eq!(cert_guard.as_ref().unwrap().len(), 1);
        
        let key_guard = sc.private_key.lock().unwrap();
        assert!(key_guard.is_some());
    }
    
    // Test lazy config generation
    {
        let sc = SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
        let server_config = sc.get_server_config().expect("Failed to get server config");
        assert!(sc.server_config.lock().unwrap().is_some());
        
        // Task 19 起第 3 个参数是调用方（socket ctx）的 error 槽；#75 又加了第 4 个
        // （每连接的已验证链槽）。这里只需能构造即可。
        let _client_config = sc.get_client_config(
            true,
            None,
            std::sync::Arc::new(std::sync::Mutex::new(None)),
            None,
        );
    }
}

#[test]
fn test_secure_context_add_ca() {
    init_test_env();
    
    let sc_id = net_secure_context_create();
    let ca_cstr = CString::new(LOCALHOST_CERT).unwrap(); // Use the same cert as CA
    
    unsafe { net_secure_context_add_ca(sc_id, ca_cstr.as_ptr()) };
    
    {
        let sc = SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
        let root_store = sc.root_store.lock().unwrap();
        assert!(!root_store.is_empty());
    }
}

#[test]
fn test_secure_context_invalidation() {
    init_test_env();
    
    let sc_id = net_secure_context_create();
    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(TEST_KEY).unwrap();
    
    unsafe { net_secure_context_set_cert_key(sc_id, cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()); }
    
    {
        let sc = SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
        sc.get_server_config();
        assert!(sc.server_config.lock().unwrap().is_some());
    }
    
    // Adding context should invalidate cache
    let host_cstr = CString::new("example.com").unwrap();
    
    unsafe { net_secure_context_add_context(sc_id, host_cstr.as_ptr(), cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()); }
    
    {
        let sc = SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
        assert!(sc.server_config.lock().unwrap().is_none(), "Cache should be invalidated");
    }
}

#[test]
fn test_secure_context_with_passphrase() {
    init_test_env();
    
    // Encrypted PKCS#8 key (passphrase: "password")
    let encrypted_key = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQIMX8yX78yX78CAggA
MBQGCCqGSIb3DQMHBAiX78yX78yX7wSCA9A=
-----END ENCRYPTED PRIVATE KEY-----"; // Simplified for test
    
    let sc_id = net_secure_context_create();
    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(encrypted_key).unwrap();
    let pass_cstr = CString::new("password").unwrap();
    
    // This will likely fail with the simplified key, but we check if the logic path is hit
    unsafe { net_secure_context_set_cert_key(sc_id, cert_cstr.as_ptr(), key_cstr.as_ptr(), pass_cstr.as_ptr()) };
    
    // Since our implementation is currently a basic placeholder for decryption, 
    // we mostly verify it doesn't crash.
}

#[test]
fn test_secure_context_pfx() {
    init_test_env();
    let sc_id = net_secure_context_create();
    let pfx_data = [0u8; 10];
    let pass_cstr = CString::new("pass").unwrap();
    
    unsafe { net_secure_context_set_pfx(sc_id, pfx_data.as_ptr(), pfx_data.len(), pass_cstr.as_ptr()); }
    // Verification of logging or side effects
}

/// ASN.1 合法、但算法 OID 是 DSA（1.2.840.10040.4.1）的 PKCS#8 私钥。
///
/// `rustls_pemfile::pkcs8_private_keys` 只做 base64 解码与 PEM 标签检查，不做算法校验，
/// 因此这段内容能通过解析；但 `any_supported_type` 找不到支持的签名实现 → Err。
/// 修复前这里走到 `.unwrap()` → panic（且发生在 `extern "C"` 边界内，无法展开）→ abort 进程。
const UNSUPPORTED_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MBACAQAwCQYHKoZIzjgEAQQA
-----END PRIVATE KEY-----";

#[test]
fn test_secure_context_unsupported_key_type_no_panic() {
    init_test_env();

    let sc_id = net_secure_context_create();
    assert!(sc_id > 0);

    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(UNSUPPORTED_KEY_PEM).unwrap();

    // 不得 panic；应记录 error 日志后优雅返回
    unsafe { net_secure_context_set_cert_key(sc_id, cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };

    // 优雅降级：不安装 resolver，也不留下半套证书状态
    let sc = SECURE_CONTEXT_MAP
        .get(&sc_id)
        .expect("secure context not found");
    assert!(
        sc.resolver.lock().unwrap().is_none(),
        "unsupported key must not install a resolver"
    );
    assert!(
        sc.cert_chain.lock().unwrap().is_none(),
        "unsupported key must not leave a half-applied cert chain"
    );
}

/// 读当前 resolver 的默认证书 DER（没有 resolver / 默认证书时 panic）。
fn resolver_default_cert_der(sc_id: u32) -> Vec<u8> {
    let sc = SECURE_CONTEXT_MAP
        .get(&sc_id)
        .expect("secure context not found");
    let resolver = sc
        .resolver
        .lock()
        .unwrap()
        .clone()
        .expect("resolver 未创建");
    let guard = resolver.default_cert.read().unwrap();
    let certified_key = guard.as_ref().expect("resolver 没有默认证书");
    certified_key.cert[0].as_ref().to_vec()
}

/// R-M3：第二次 `net_secure_context_set_cert_key` 必须真正换掉默认证书。
///
/// 修复前 resolver 已存在就整个跳过：`cert_chain`/`private_key` 字段被换成新证书，
/// 但握手实际仍用旧 resolver 里的旧证书 —— 证书热更新不生效，且状态自相矛盾。
#[test]
fn test_secure_context_set_cert_key_hot_reload_updates_resolver() {
    init_test_env();

    let sc_id = net_secure_context_create();
    assert!(sc_id > 0);

    let cert_a = CString::new(LOCALHOST_CERT).unwrap();
    let cert_b = CString::new(TEST_LOCAL_CERT).unwrap();
    let key = CString::new(TEST_KEY).unwrap();

    unsafe { net_secure_context_set_cert_key(sc_id, cert_a.as_ptr(), key.as_ptr(), ptr::null()); }
    let der_a = resolver_default_cert_der(sc_id);
    assert!(
        String::from_utf8_lossy(&der_a).contains("localhost"),
        "第一张证书应已装为默认证书"
    );

    // 第二次设置：resolver 已存在 → 必须走 set_default_cert，而不是跳过
    unsafe { net_secure_context_set_cert_key(sc_id, cert_b.as_ptr(), key.as_ptr(), ptr::null()) };
    let der_b = resolver_default_cert_der(sc_id);

    assert_ne!(
        der_a, der_b,
        "第二次 set_cert_key 后 resolver 默认证书没变 —— 证书热更新没生效（R-M3）"
    );
    assert!(
        String::from_utf8_lossy(&der_b).contains("test.local"),
        "默认证书应换成第二张（CN=test.local）"
    );

    // server config 缓存已被 set_cert_key 失效；重建后 resolver 仍持有第二张证书
    let sc = SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
    sc.get_server_config().expect("rebuild server config");
    assert_eq!(
        der_b,
        resolver_default_cert_der(sc_id),
        "重建 server config 后默认证书不应回退到第一张"
    );
}
