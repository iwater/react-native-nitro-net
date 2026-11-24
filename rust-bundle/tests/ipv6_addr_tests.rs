//! IPv6 字面量的连接地址解析（Task 31 Step 3 ①）
//!
//! 【结论先说】原计划要「给 IPv6 字面量加方括号」，实测**不成立且有害**：
//!   · 不加括号（`::1:443`）：22 组 × 2 端口全部解析正确 —— `ToSocketAddrs for str`
//!     先试 `SocketAddr::from_str`（IPv6 无括号无端口 → 失败），再按最后一个 ':'
//!     拆成 (host, port)。
//!   · 加括号（`[::1%lo0]:443`）：带 **zone id** 的主机直接报
//!     "nodename nor servname provided"，不加括号却正常。
//! 所以真正该做的是**别拼字符串**，用元组 (host, port) —— 对 v4 / v6 / 主机名 /
//! zone id 全部等价且无歧义。本文件把这三种写法的结果钉下来，防止以后有人
//! "照着文档"改回字符串拼接、或反过来给 IPv6 加括号。

use std::net::ToSocketAddrs;

const HOSTS: [&str; 11] = [
    "::1",
    "::",
    "fe80::1",
    "2001:db8::1",
    "2001:db8:0:0:0:0:0:1",
    "::ffff:1.2.3.4",
    "0:0:0:0:0:0:0:1",
    "1::",
    "127.0.0.1",
    "localhost",
    // zone id：加括号会坏，不加括号与元组形式都正常
    "::1%lo0",
];
const PORTS: [u16; 2] = [443, 8080];

fn resolve(a: impl ToSocketAddrs) -> Result<Vec<String>, String> {
    match a.to_socket_addrs() {
        Ok(iter) => Ok(iter.map(|s| s.to_string()).collect()),
        Err(e) => Err(e.to_string()),
    }
}

/// 元组形式（实现现在用的）与"裸字符串拼接"形式必须等价 —— 保证这次改动没有改变行为
#[test]
fn tuple_form_matches_bare_string_form() {
    for h in HOSTS {
        for p in PORTS {
            let tuple = resolve((h, p));
            let bare = resolve(format!("{}:{}", h, p));
            assert_eq!(
                tuple, bare,
                "host={} port={}：元组形式与裸字符串形式结果不一致", h, p
            );
        }
    }
}

/// 判别性：**加**方括号在 zone id 上会失败。这条是本文件存在的理由——
/// 如果哪天它绿了（加括号也能解析 zone id），说明平台/依赖行为变了，
/// 可以重新评估，但当前绝不能给 IPv6 加括号。
#[test]
fn bracketed_form_breaks_zone_id() {
    let zone = "::1%lo0";
    let bare = resolve(format!("{}:{}", zone, 443));
    let brack = resolve(format!("[{}]:{}", zone, 443));
    assert!(bare.is_ok(), "裸形式 `::1%lo0:443` 应能解析，实际: {:?}", bare);
    assert!(brack.is_err(), "带 zone id 加括号本应失败，实际成功: {:?}", brack);
}

/// IPv6 字面量能被解析成正确的地址与端口（这是本项真正在保的东西）
#[test]
fn ipv6_literals_resolve_to_expected_addr() {
    for (h, want_ip) in [
        ("::1", "::1"),
        ("::", "::"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("2001:db8::1", "2001:db8::1"),
    ] {
        for p in PORTS {
            let addrs = resolve((h, p)).unwrap_or_else(|e| panic!("{} 解析失败: {}", h, e));
            assert_eq!(addrs.len(), 1, "{} 应解析出唯一地址，实际 {:?}", h, addrs);
            assert!(addrs[0].contains(want_ip), "{} -> {} 不含 {}", h, addrs[0], want_ip);
            assert!(addrs[0].ends_with(&format!(":{}", p)), "{} 端口不对: {}", h, addrs[0]);
        }
    }
}
