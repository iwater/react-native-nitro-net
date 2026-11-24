#!/usr/bin/env python3
"""解析 M0b 抓到的 Chrome ClientHello 与 H2 首帧。"""
import hashlib
import json
import sys

import hpack

GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
          0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}


def parse_client_hello(data: bytes):
    assert data[0] == 22, "not a handshake record"
    rec_len = int.from_bytes(data[3:5], "big")
    hs = data[5:5 + rec_len]
    assert hs[0] == 1, "not ClientHello"
    p = 4
    legacy_version = int.from_bytes(hs[p:p + 2], "big"); p += 2
    p += 32  # random
    sid_len = hs[p]; p += 1 + sid_len
    cs_len = int.from_bytes(hs[p:p + 2], "big"); p += 2
    ciphers = [int.from_bytes(hs[p + i:p + i + 2], "big") for i in range(0, cs_len, 2)]
    p += cs_len
    comp_len = hs[p]; p += 1 + comp_len
    ext_len = int.from_bytes(hs[p:p + 2], "big"); p += 2
    exts = []
    end = p + ext_len
    while p + 4 <= end:
        typ = int.from_bytes(hs[p:p + 2], "big")
        ln = int.from_bytes(hs[p + 2:p + 4], "big")
        body = hs[p + 4:p + 4 + ln]
        exts.append((typ, body))
        p += 4 + ln
    return legacy_version, ciphers, exts


def ext(exts, typ):
    for t, b in exts:
        if t == typ:
            return b
    return None


def main(path_hello: str, path_h2: str):
    hello = open(path_hello, "rb").read()
    version, ciphers, exts = parse_client_hello(hello)
    plain = [c for c in ciphers if c not in GREASE]
    ext_ids = [t for t, _ in exts]
    ext_plain = [t for t in ext_ids if t not in GREASE]

    groups = []
    b = ext(exts, 10)
    if b:
        n = int.from_bytes(b[0:2], "big")
        groups = [int.from_bytes(b[2 + i:4 + i], "big") for i in range(0, n, 2)]
    points = []
    b = ext(exts, 11)
    if b:
        n = b[0]
        points = list(b[1:1 + n])
    sigalgs = []
    b = ext(exts, 13)
    if b:
        n = int.from_bytes(b[0:2], "big")
        sigalgs = [int.from_bytes(b[2 + i:4 + i], "big") for i in range(0, n, 2)]
    sni = ext(exts, 0)
    alpn = ext(exts, 16)
    alpn_str = ""
    if alpn:
        # ALPN: list_len(2) then len-prefixed protocol names
        q = 2
        while q < len(alpn):
            ln = alpn[q]
            alpn_str += alpn[q + 1:q + 1 + ln].decode("latin1") + ","
            q += 1 + ln
        alpn_str = alpn_str.rstrip(",")

    # JA3（含 GREASE，随机导致不稳定；仅作参考）
    ja3 = ",".join([
        str(version),
        "-".join(str(c) for c in ciphers),
        "-".join(str(t) for t in ext_ids),
        "-".join(str(g) for g in groups),
        "-".join(str(p) for p in points),
    ])
    ja3_hash = hashlib.md5(ja3.encode()).hexdigest()

    # JA4（TLS 1.3 client；按 foxio 规范实现：剔除 GREASE/SNI/ALPN，排序后取哈希前 12 位）
    tls13 = 0x0304 in [v for v in [int.from_bytes(ext(exts, 43), "big") if ext(exts, 43) else 0]]
    # 用 supported_versions 判断是否含 TLS1.3
    sv = ext(exts, 43)
    tls13 = bool(sv) and (0x0304 in [int.from_bytes(sv[i:i + 2], "big") for i in range(1, len(sv), 2)])
    ver = "13" if tls13 else "12"
    has_sni = "d" if sni is not None else "i"
    ja4_a = f"t{ver}{has_sni}{len(plain):02d}{len(ext_plain):02d}{alpn_str[:2] if alpn_str else '00'}"
    ja4_b = hashlib.sha256(",".join(str(c) for c in sorted(plain)).encode()).hexdigest()[:12]
    ext_for_c = [t for t in ext_plain if t not in (0, 16)]
    sig_str = ",".join(str(s) for s in sigalgs)
    ja4_c = hashlib.sha256(
        (",".join(str(t) for t in sorted(ext_for_c)) + "_" + sig_str).encode()
    ).hexdigest()[:12]
    ja4 = f"{ja4_a}_{ja4_b}_{ja4_c}"

    print("== TLS ==")
    print("legacy_version", hex(version))
    print("cipher_count", len(ciphers), "non_grease", len(plain))
    print("ciphers", [hex(c) for c in plain])
    print("extension_order", [hex(t) for t in ext_plain])
    print("groups", [hex(g) for g in groups])
    print("sigalgs", [hex(s) for s in sigalgs])
    print("alpn", alpn_str or "(none)")
    print("sni", "present" if sni is not None else "absent")
    print("ja3", ja3_hash)
    print("ja4", ja4)

    # ---- H2 ----
    h2 = open(path_h2, "rb").read()
    print("\n== H2 ==")
    assert h2[:24] == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "bad preface"
    p = 24
    decoder = hpack.Decoder()
    frame_no = 0
    while p + 9 <= len(h2) and frame_no < 6:
        length = int.from_bytes(h2[p:p + 3], "big")
        ftype = h2[p + 3]
        flags = h2[p + 4]
        sid = int.from_bytes(h2[p + 5:p + 9], "big") & 0x7fffffff
        payload = h2[p + 9:p + 9 + length]
        p += 9 + length
        frame_no += 1
        name = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 4: "SETTINGS",
                8: "WINDOW_UPDATE"}.get(ftype, str(ftype))
        print(f"frame {name} len={length} flags={flags:#x} sid={sid}")
        if ftype == 4:
            entries = [(
                int.from_bytes(payload[i:i + 2], "big"),
                int.from_bytes(payload[i + 2:i + 6], "big"),
            ) for i in range(0, length, 6)]
            print("  settings", entries)
        elif ftype == 8:
            print("  window_increment", int.from_bytes(payload, "big") & 0x7fffffff)
        elif ftype == 1:
            try:
                body = payload
                # PRIORITY flag: 5 bytes (stream dep 4 + weight 1)
                if flags & 0x20:
                    body = body[5:]
                # PADDED flag: 1 byte pad length at the start + padding at the end
                if flags & 0x8:
                    pad = body[0]
                    body = body[1:len(body) - pad]
                headers = decoder.decode(body)
                print("  header_order", [k for k, _ in headers])
                for k, v in headers:
                    print(f"    {k}: {v[:90]}")
            except Exception as e:
                print("  hpack error", e)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
