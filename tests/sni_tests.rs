use rust_c_net::{
    net_init, net_connect_tls, net_create_socket, 
    net_create_server, net_create_secure_context, net_listen_tls,
    net_secure_context_add_context, net_get_peer_certificate_json,
    net_resume, net_get_server_local_address
};
use std::ffi::{CString, CStr};
use std::ptr;
use std::time::Duration;

mod common;
use common::{
    init_test_env, mock_callback, wait_for_event, clear_events,
};

// Test certificates and keys (Self-signed for localhost and test.local)
// We use the same key for both to simplify testing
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

#[tokio::test]
async fn test_sni_dynamic_resolution() {
    init_test_env();
    clear_events();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context with default cert (localhost)
    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(TEST_KEY).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "Failed to create secure context");

    // 3. Add SNI context for test.local
    let hostname = CString::new("test.local").unwrap();
    let sni_cert_cstr = CString::new(TEST_LOCAL_CERT).unwrap();
    unsafe { net_secure_context_add_context(sc_id, hostname.as_ptr(), sni_cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()); }

    // 4. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 5. Connect Client 1 to 'localhost' (should get default cert)
    let client1_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni_lh = CString::new("localhost").unwrap();
    unsafe { net_connect_tls(client1_id, host.as_ptr(), port as i32, sni_lh.as_ptr(), 0); }
    wait_for_event(client1_id, common::EVENT_CONNECT, 2000).await;
    net_resume(client1_id);

    let mut json_buf = [0i8; 8192];
    unsafe { net_get_peer_certificate_json(client1_id, json_buf.as_mut_ptr(), json_buf.len()); }
    let json_str1 = unsafe { CStr::from_ptr(json_buf.as_ptr()).to_string_lossy() };
    let info1: serde_json::Value = serde_json::from_str(&json_str1).unwrap();
    let cn1 = info1["subject"]["CN"].as_str().unwrap();
    assert_eq!(cn1, "localhost");
    assert!(info1.get("serial_number").is_some(), "SNI cert should have serial_number");

    // 6. Connect Client 2 to 'test.local' (should get SNI cert)
    let client2_id = net_create_socket();
    let sni_test = CString::new("test.local").unwrap();
    unsafe { net_connect_tls(client2_id, host.as_ptr(), port as i32, sni_test.as_ptr(), 0); }
    wait_for_event(client2_id, common::EVENT_CONNECT, 2000).await;
    net_resume(client2_id);

    unsafe { net_get_peer_certificate_json(client2_id, json_buf.as_mut_ptr(), json_buf.len()); }
    let json_str2 = unsafe { CStr::from_ptr(json_buf.as_ptr()).to_string_lossy() };
    let info2: serde_json::Value = serde_json::from_str(&json_str2).unwrap();
    let cn2 = info2["subject"]["CN"].as_str().unwrap();
    assert_eq!(cn2, "test.local");
    assert!(info2.get("serial_number").is_some(), "SNI cert should have serial_number");

    println!("SNI Test PASSED: localhost -> {}, test.local -> {}", cn1, cn2);
}

#[tokio::test]
async fn test_sni_fallback_to_default() {
    init_test_env();
    clear_events();

    unsafe { net_init(Some(mock_callback), ptr::null_mut()); }

    let cert_cstr = CString::new(LOCALHOST_CERT).unwrap();
    let key_cstr = CString::new(TEST_KEY).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };

    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // Connect with unknown SNI
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni_unknown = CString::new("unknown.site").unwrap();
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni_unknown.as_ptr(), 0); }
    wait_for_event(client_id, common::EVENT_CONNECT, 2000).await;
    net_resume(client_id);

    let mut json_buf = [0i8; 8192];
    unsafe { net_get_peer_certificate_json(client_id, json_buf.as_mut_ptr(), json_buf.len()); }
    let json_str = unsafe { CStr::from_ptr(json_buf.as_ptr()).to_string_lossy() };
    let info: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    let cn = info["subject"]["CN"].as_str().unwrap();
    
    // Should fallback to default cert (localhost)
    assert_eq!(cn, "localhost");
    assert!(info.get("serial_number").is_some(), "Fallback cert should have serial_number");
    println!("SNI Fallback Test PASSED: unknown.site -> {}", cn);
}
