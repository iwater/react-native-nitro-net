//! 默认 rustls 路径的**已验证链**（#75，闭合 #66 里可做的部分）。
//!
//! node 的 `getPeerCertificate(true)` 用的是**已验证链**：服务端通常不下发根，
//! OpenSSL 会从信任库把根补上（#64 实测四种形状）。rustls 这边
//! `peer_certificates()`（`common_state.rs:139`，值来自 `client/tls13.rs:1199` 的
//! `server_cert.cert_chain`）只有**对端下发的那截**，已验证路径本身不导出。
//!
//! 但补齐它不需要重新实现 X.509 路径构建：
//! - `ServerCertVerifier::verify_server_cert` 的入参里就有 leaf + 全部 intermediates
//!   （`rustls/src/verify.rs:83`）；
//! - rustls 把 webpki 的链验证包成了**公开函数**
//!   `client::verify_server_cert_signed_by_trust_anchor`（`webpki/verify.rs:26`，
//!   文档明写「primarily useful when building a custom certificate verifier」）。
//!
//! 于是这里的做法是两步，顺序不能反：
//! 1. 用 subject/issuer DN 串起一条**候选**路径（DN 只当筛子）；
//! 2. 把「leaf + 这条路径的中间证书 + 单个候选根」交给上面那个函数**证明**它成立。
//!    证明不成立就返回 `None`，调用方回落到对端链 —— **不允许「DN 看着对就当验证过」**，
//!    那等于把一条没校验过的路径当成已验证链交给调用方。
//!
//! ⚠️ 信任锚的 **DER** 只从「我们手上确实有证书本体」的来源来（系统根库
//! `rustls_native_certs`、以及 `net_secure_context_add_ca` 交进来的 PEM）。
//! 编译进来的 `webpki_roots::TLS_SERVER_ROOTS` 只有 subject/SPKI 两个字段
//! （`rustls-pki-types` 的 `TrustAnchor` 就没有整证书字段），拿不出根证书本体，
//! 所以那条来源上**补不出根**，会安静回落到对端链 —— 这是能力边界，不是漏检，
//! 已写进 `docs/node_compatibility_deviations.md` §5.1。
use std::sync::{Arc, Mutex};

use log::debug;
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::RootCertStore;
use x509_parser::prelude::*;

/// 每条连接一个（`establish_client_tls` 里创建，跟着 `LazyVerifier` 走）。
/// 握手后再读一次就能拿到链；不放在 socket ctx 里是为了少一层跨任务状态。
pub type VerifiedChainSink = Arc<Mutex<Option<Vec<Vec<u8>>>>>;

#[derive(Clone)]
struct Link {
    der: Vec<u8>,
    subject: String,
    issuer: String,
}

/// DN → 可比较的键。非 UTF-8 的属性值直接放弃（返回 None ⇒ 不补根），
/// 因为我们没有可靠的规范化形态；宁可少给一条链，也不要拼错链。
fn dn_key(name: &X509Name) -> Option<String> {
    let mut parts = Vec::new();
    for rdn in name.iter() {
        for attr in rdn.iter() {
            let value = attr.as_str().ok()?;
            parts.push(format!("{}={}", attr.attr_type(), value));
        }
    }
    (!parts.is_empty()).then(|| parts.join(","))
}

fn link(der: &[u8]) -> Option<Link> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    Some(Link {
        der: der.to_vec(),
        subject: dn_key(cert.subject())?,
        issuer: dn_key(cert.issuer())?,
    })
}

/// 从 `current_issuer` 出发，在 pool 里找出连到 `anchor_subject` 的中间证书序列。
/// 深度上限只防畸形材料（真实链极少超过 3 级）；命中后仍要走证明，所以放宽不会造成误报。
fn reaches(
    current_issuer: &str,
    anchor_subject: &str,
    pool: &[Link],
    used: &mut Vec<bool>,
    path: &mut Vec<Link>,
    depth: usize,
) -> bool {
    if current_issuer == anchor_subject {
        return true;
    }
    if depth >= 4 {
        return false;
    }
    for (i, candidate) in pool.iter().enumerate() {
        if used[i] || candidate.subject != current_issuer {
            continue;
        }
        used[i] = true;
        path.push(candidate.clone());
        if reaches(&candidate.issuer, anchor_subject, pool, used, path, depth + 1) {
            return true;
        }
        path.pop();
        used[i] = false;
    }
    false
}

/// 证明「leaf → path → anchor」是一条**有效**路径（签名、有效期、CA 约束、EKU 全查）。
/// `algs` 由调用方提供（`CryptoProvider` 构造有分配，不该每个候选来一次）。
fn proves(
    end_entity: &CertificateDer<'_>,
    path: &[Link],
    anchor_der: &[u8],
    now: UnixTime,
    algs: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
) -> bool {
    let parsed = match ParsedCertificate::try_from(end_entity) {
        Ok(cert) => cert,
        Err(_) => return false,
    };
    let mut store = RootCertStore::empty();
    // add() 自身就拒掉「拿终端证书当锚点」那一类，失败 ⇒ 这条候选不成立。
    if store.add(CertificateDer::from(anchor_der.to_vec())).is_err() {
        return false;
    }
    let intermediates: Vec<CertificateDer<'_>> = path
        .iter()
        .map(|item| CertificateDer::from(item.der.as_slice()))
        .collect();
    verify_server_cert_signed_by_trust_anchor(&parsed, &store, &intermediates, now, algs).is_ok()
}

/// 返回 node 形状的已验证链（leaf 在前，根在最后）；任何环节不确定就返回 `None`。
pub fn build_verified_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    trusted_root_ders: &[CertificateDer<'static>],
    now: UnixTime,
) -> Option<Vec<Vec<u8>>> {
    if trusted_root_ders.is_empty() {
        return None;
    }
    let leaf = link(end_entity.as_ref())?;
    // 自签名叶子不补根：链本来就一级，追加同一张证书会变成重复项。
    // （rustls 默认路径下这种证书通常已经校验失败，走不到这里。）
    if leaf.subject == leaf.issuer {
        return None;
    }
    let provider = rustls::crypto::ring::default_provider();
    let algs = provider.signature_verification_algorithms.all;
    let pool: Vec<Link> = intermediates
        .iter()
        .filter_map(|der| link(der.as_ref()))
        .collect();
    let anchors: Vec<Link> = trusted_root_ders
        .iter()
        .filter_map(|der| link(der.as_ref()))
        .collect();

    for anchor in &anchors {
        let mut used = vec![false; pool.len()];
        let mut path: Vec<Link> = Vec::new();
        if !reaches(&leaf.issuer, &anchor.subject, &pool, &mut used, &mut path, 0) {
            continue;
        }
        if !proves(end_entity, &path, &anchor.der, now, algs) {
            debug!(
                "verified chain candidate rejected by webpki: {} level(s)",
                path.len()
            );
            continue;
        }
        let mut chain = Vec::with_capacity(path.len() + 2);
        chain.push(leaf.der.clone());
        chain.extend(path.iter().map(|item| item.der.clone()));
        chain.push(anchor.der.clone());
        return Some(chain);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA_PEM: &str = include_str!("../tests/fixtures/https_proxy/ca.pem");
    const LEAF_PEM: &str = include_str!("../tests/fixtures/https_proxy/origin.pem");

    fn der_of(pem: &str) -> Vec<u8> {
        use std::io::Cursor;
        let mut reader = Cursor::new(pem.as_bytes());
        let mut certs = rustls_pemfile::certs(&mut reader);
        certs
            .next()
            .expect("fixture 里至少有一张证书")
            .expect("fixture 证书可解析")
            .to_vec()
    }

    #[test]
    fn dn_key_and_link_parse_real_fixtures() {
        let leaf_der = der_of(LEAF_PEM);
        let ca_der = der_of(CA_PEM);
        let leaf = link(&leaf_der).expect("leaf parses");
        let ca = link(&ca_der).expect("ca parses");
        assert_ne!(leaf.subject, leaf.issuer, "leaf 不应自签名");
        assert_eq!(leaf.issuer, ca.subject, "fixtures 的 DN 关系是测试前提");
    }

    #[test]
    fn chain_is_completed_with_the_trust_anchor() {
        let leaf_der = der_of(LEAF_PEM);
        let ca_der = der_of(CA_PEM);
        let leaf = CertificateDer::from(leaf_der.clone());
        let roots = [CertificateDer::from(ca_der.clone())];
        let chain = build_verified_chain(
            &leaf,
            &[],
            &roots,
            rustls::pki_types::UnixTime::now(),
        )
        .expect("leaf-only 应当补出根");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], leaf_der);
        assert_eq!(chain[1], ca_der);
    }

    #[test]
    fn a_non_issuing_anchor_is_not_reported_as_chain() {
        // 反证：拿一张**不是**签发者的证书当信任库，DN 接不上 ⇒ 不补根。
        // 这里用叶证书冒充锚点。
        let leaf_der = der_of(LEAF_PEM);
        let leaf = CertificateDer::from(leaf_der.clone());
        let roots = [CertificateDer::from(leaf_der.clone())];
        assert!(build_verified_chain(
            &leaf,
            &[],
            &roots,
            rustls::pki_types::UnixTime::now()
        )
        .is_none());
    }
}
