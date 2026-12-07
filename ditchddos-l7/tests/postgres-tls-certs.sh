#!/usr/bin/env bash
# Throwaway CA and a server certificate whose only name is pg.test, for tests/postgres_tls.rs
# and the `tls` profile of compose.yaml. Usage: tests/postgres-tls-certs.sh [DIR]
set -euo pipefail

dir=${1:-"$(dirname "$0")/../target/postgres-tls"}
mkdir -p "$dir"
cd "$dir"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=ditchddos test CA" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=pg.test" -keyout server.key -out server.csr 2>/dev/null
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
    -extfile <(printf 'subjectAltName=DNS:pg.test\nextendedKeyUsage=serverAuth\n') \
    -out server.pem 2>/dev/null
rm -f server.csr ca.srl ca.key
chmod 0644 ca.pem server.pem server.key

echo "DITCHDDOS_TEST_POSTGRES_TLS_CA=$(pwd)/ca.pem"
