#!/usr/bin/env python3
"""M0b 参考指纹抓取：本地 TLS 服务器接住 Chrome 的 ClientHello 与 H2 首帧。

不连外网：Chrome 通过 --host-resolver-rules 把目标域名指到 127.0.0.1。
抓到的 TLS/H2 指纹与真实连接一致（headless 只影响 UA/Client Hints，不影响
ClientHello 与 SETTINGS）。输出：
  /tmp/cf_capture/clienthello.bin  —— 原始 ClientHello（含 TLS record 头）
  /tmp/cf_capture/h2.bin           —— TLS 解密后的前 4096 字节（preface+帧）
"""
import socket
import ssl
import sys
import time

OUT = "/tmp/cf_capture"
PORT = 18443


def peek_full_client_hello(conn: socket.socket) -> bytes:
    """ClientHello 可能跨多个 TCP 段；按 TLS record 长度等齐。"""
    conn.settimeout(2.0)
    buf = b""
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            chunk = conn.recv(65536, socket.MSG_PEEK)
        except socket.timeout:
            break
        if len(chunk) >= 5:
            record_len = int.from_bytes(chunk[3:5], "big")
            if len(chunk) >= 5 + record_len:
                return chunk[: 5 + record_len]
        if len(chunk) == len(buf):
            time.sleep(0.01)
        buf = chunk
    return buf


def main() -> int:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{OUT}/cert.pem", f"{OUT}/key.pem")
    ctx.set_alpn_protocols(["h2"])

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(1)
    srv.settimeout(20)
    print(f"listening on {PORT}", flush=True)

    conn, addr = srv.accept()
    print("accepted", addr, flush=True)

    hello = peek_full_client_hello(conn)
    with open(f"{OUT}/clienthello.bin", "wb") as f:
        f.write(hello)
    print(f"clienthello bytes={len(hello)}", flush=True)

    tls = ctx.wrap_socket(conn, server_side=True)
    print("alpn=", tls.selected_alpn_protocol(), flush=True)

    frames = b""
    tls.settimeout(3.0)
    deadline = time.time() + 6
    while len(frames) < 4096 and time.time() < deadline:
        try:
            chunk = tls.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        frames += chunk
    with open(f"{OUT}/h2.bin", "wb") as f:
        f.write(frames)
    print(f"h2 bytes={len(frames)}", flush=True)
    try:
        tls.close()
    except Exception:
        pass
    srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
