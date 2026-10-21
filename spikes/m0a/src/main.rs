//! M0a 可行性 spike：验证「BoringSSL + H2 引擎能编译」以及**指纹控制点可表达/可观测**。
//!
//! 1. `btls` 暴露 ALPS（`add_application_settings` / `set_alps_use_new_codepoint`）。
//! 2. `wreq-proto` 的 `Http2Options` 能表达 SETTINGS 的顺序与值、pseudo-header 顺序。
//! 3. 用 `http2::client` 在内存 duplex 上真发一次握手，抓出首个 SETTINGS 帧，
//!    核对它**恰好**是 Chrome 的 4 项（1/2/4/6）且顺序可控。
//!
//! 这一步不发真实网络请求；iOS/Android 交叉编译与包体在 M0a 的后续步骤。

use std::error::Error;

use btls::ssl::{Ssl, SslContextBuilder, SslMethod};
use http2::frame::{PseudoId, PseudoOrder, SettingId, SettingsOrder};
use tokio::io::AsyncReadExt;
use wreq_proto::http2::Http2Options;

/// Chrome 首帧 SETTINGS 的目标：id / 值（M0b 会用真 Chrome 抓包校准）
const CHROME_SETTINGS: [(u16, u32); 4] = [
    (0x0001, 65_536),   // HEADER_TABLE_SIZE
    (0x0002, 0),        // ENABLE_PUSH
    (0x0004, 6_291_456), // INITIAL_WINDOW_SIZE
    (0x0006, 262_144),  // MAX_HEADER_LIST_SIZE
];

fn chrome_h2_options() -> Http2Options {
    Http2Options::builder()
        // 只设 Chrome 会发的那 4 项：其余字段保持 None，编码器会跳过
        .header_table_size(CHROME_SETTINGS[0].1)
        .enable_push(CHROME_SETTINGS[1].1 != 0)
        .initial_window_size(CHROME_SETTINGS[2].1)
        .max_header_list_size(CHROME_SETTINGS[3].1)
        // 连接窗口大于默认值 → 引擎会额外发 WINDOW_UPDATE，这是 Chrome 的行为
        .initial_connection_window_size(15_663_105u32)
        .headers_pseudo_order(
            PseudoOrder::builder()
                // Chrome 实测顺序是 m,a,s,p（不是 m,s,a,p）
                .push(PseudoId::Method)
                .push(PseudoId::Authority)
                .push(PseudoId::Scheme)
                .push(PseudoId::Path)
                .build(),
        )
        .settings_order(
            SettingsOrder::builder()
                .push(SettingId::HeaderTableSize)
                .push(SettingId::EnablePush)
                .push(SettingId::InitialWindowSize)
                .push(SettingId::MaxHeaderListSize)
                .build(),
        )
        .build()
}

/// H2 SETTINGS 的 payload（每项 2 字节 id + 4 字节值）——M2 的数据面才用到。
fn h2_settings_payload() -> Vec<u8> {
    CHROME_SETTINGS
        .iter()
        .flat_map(|(id, value)| {
            id.to_be_bytes()
                .into_iter()
                .chain(value.to_be_bytes().into_iter())
        })
        .collect()
}

/// 起一次内存中的 H2 握手，返回服务端视角收到的前 64 字节。
async fn capture_first_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
    use http2::client;

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let mut builder = client::Builder::new();
    builder
        .header_table_size(CHROME_SETTINGS[0].1)
        .enable_push(false)
        .initial_window_size(CHROME_SETTINGS[2].1)
        .max_header_list_size(CHROME_SETTINGS[3].1)
        .initial_connection_window_size(15_663_105u32)
        .headers_pseudo_order(
            PseudoOrder::builder()
                // Chrome 实测顺序是 m,a,s,p（不是 m,s,a,p）
                .push(PseudoId::Method)
                .push(PseudoId::Authority)
                .push(PseudoId::Scheme)
                .push(PseudoId::Path)
                .build(),
        )
        .settings_order(
            SettingsOrder::builder()
                .push(SettingId::HeaderTableSize)
                .push(SettingId::EnablePush)
                .push(SettingId::InitialWindowSize)
                .push(SettingId::MaxHeaderListSize)
                .build(),
        );
    let (_send, connection) = builder
        .handshake::<_, bytes::Bytes>(client_io)
        .await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while got.len() < 64 {
        let n = server_io.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        // 至少拿到 preface(24) + 帧头(9) + payload 才停
        if got.len() >= 33 {
            let len = ((got[24] as usize) << 16) | ((got[25] as usize) << 8) | got[26] as usize;
            if got.len() >= 33 + len {
                break;
            }
        }
    }
    Ok(got)
}

/// 解析 preface + 首个 SETTINGS 帧的 payload。
fn parse_first_settings(buf: &[u8]) -> Result<Vec<(u16, u32)>, Box<dyn Error>> {
    if buf.len() < 33 || &buf[..24] != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        return Err("missing HTTP/2 preface".into());
    }
    let len = ((buf[24] as usize) << 16) | ((buf[25] as usize) << 8) | buf[26] as usize;
    if buf[27] != 0x04 {
        return Err(format!("first frame type is {:#x}, expected SETTINGS", buf[27]).into());
    }
    if buf.len() < 33 + len {
        return Err("truncated SETTINGS frame".into());
    }
    let payload = &buf[33..33 + len];
    if payload.len() % 6 != 0 {
        return Err("SETTINGS payload not a multiple of 6".into());
    }
    Ok(payload
        .chunks(6)
        .map(|c| {
            (
                u16::from_be_bytes([c[0], c[1]]),
                u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
            )
        })
        .collect())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let opts = chrome_h2_options();
    println!("h2.settings_order = {:?}", opts.settings_order);
    println!("h2.pseudo_order   = {:?}", opts.headers_pseudo_order);
    println!("h2.initial_window = {}", opts.initial_window_size);
    println!("h2.conn_window    = {}", opts.initial_conn_window_size);
    println!("h2.max_frame      = {:?}", opts.max_frame_size);

    // ALPS：⚠️ btls 的 add_application_settings 参数是 **ALPN 协议名**，不是 settings payload
    // （BoringSSL 的 proto 与 settings 是两个参数，btls 封装把 settings 固定为 null）。
    // ClientHello 里的 0x44cd 只携带 `00 03 02 "h2"`（5 字节）；真正的 settings 在
    // EncryptedExtensions（M2 的数据面）。
    let mut sb = SslContextBuilder::new(SslMethod::tls())?;
    // phantom fork 的 BoringSSL 支持 ML-DSA；stock btls 的名称表没有这三项
    sb.set_sigalgs_list(
        "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:\
         rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
         rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    )?;
    println!("sigalgs.ok = true");
    let ctx = sb.build();
    let mut ssl = Ssl::new(&ctx)?;
    ssl.set_alps_use_new_codepoint(true);
    ssl.add_application_settings(b"h2")?;
    println!("alps.extension_payload_bytes = 5");
    println!("h2.settings_payload_bytes = {}", h2_settings_payload().len());

    // 首帧 SETTINGS：必须是 Chrome 的 4 项、顺序与值都对
    let bytes = capture_first_bytes().await?;
    let settings = parse_first_settings(&bytes)?;
    println!("h2.first_settings = {:?}", settings);
    let expected = CHROME_SETTINGS.to_vec();
    if settings != expected {
        return Err(format!(
            "SETTINGS mismatch: got {:?}, expected {:?}",
            settings, expected
        )
        .into());
    }

    println!("M0A_OK host");
    Ok(())
}
