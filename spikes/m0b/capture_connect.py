#!/usr/bin/env python3
"""抓 curl_cffi/libcurl-impersonate 的 ClientHello + H2 首帧（CONNECT 代理模式）。"""
import socket
import ssl
import sys
import time

OUT = "/tmp/cf_capture"
PORT = 18444


def peek_full(conn: socket.socket) -> bytes:
    conn.settimeout(2.0)
    buf = b""
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            chunk = conn.recv(65536, socket.MSG_PEEK)
        except socket.timeout:
            break
        if len(chunk) >= 5:
            rlen = int.from_bytes(chunk[3:5], "big")
            if len(chunk) >= 5 + rlen:
                return chunk[: 5 + rlen]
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
    print(f"connect-proxy on {PORT}", flush=True)

    conn, addr = srv.accept()
    # CONNECT 头（逐字节，别吃掉后面的 ClientHello）
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        b = conn.recv(1)
        if not b:
            return 1
        head += b
    print("connect:", head.split(b"\r\n")[0].decode("latin1"), flush=True)
    conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

    hello = peek_full(conn)
    open(f"{OUT}/curl_clienthello.bin", "wb").write(hello)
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
    open(f"{OUT}/curl_h2.bin", "wb").write(frames)
    print(f"h2 bytes={len(frames)}", flush=True)
    try:
        tls.close()
    except Exception:
        pass
    srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
