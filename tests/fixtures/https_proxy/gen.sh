#!/usr/bin/env bash
# 重新生成 https 代理测试所需的证书（当前 PEM 已提交，正常不需要跑）。
#
# 与 tests/cert.pem 的区别：那张没有 SAN，WebPkiServerVerifier 的主机名校验必败，
# 只能配 rejectUnauthorized=false 用。这里用一张带 SAN 的叶子证书 + 独立 CA，
# 才能测「校验通过」的正向路径与两跳信任隔离。
set -eu
cd "$(dirname "$0")"

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj '/CN=Test Proxy CA' \
  -keyout ca.key -out ca.pem -addext 'basicConstraints=critical,CA:TRUE'
openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout proxy.key -out proxy.csr
openssl x509 -req -in proxy.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -out proxy.pem \
  -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1')

# 内外两层复用同一套材料：测试只关心「两跳各自握手」，不关心两跳证书是否不同
cp proxy.pem origin.pem
cp proxy.key origin.key

# ca.key 不提交（脚本可重建）；ca.pem 要提交，测试用它做唯一信任锚
rm -f proxy.csr ca.key ca.srl

echo "regenerated: ca.pem proxy.pem proxy.key origin.pem origin.key"
