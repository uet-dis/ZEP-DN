#!/usr/bin/env bash
# Throw-away PKI for the mock-gNMI benchmark (never reused elsewhere). Usage: make_pki.sh <outdir>
set -euo pipefail
O=${1:?outdir}; mkdir -p "$O"; cd "$O"
umask 077
cert() {  # name subject [san]
  openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null
  if [ -n "${3:-}" ]; then printf 'subjectAltName=%s\n' "$3" > "$1.ext"; EXT="-extfile $1.ext"; else EXT=""; fi
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -out "$1.crt" -days 7 $EXT 2>/dev/null
}
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 7 -subj "/CN=mockbench-CA" 2>/dev/null
cert gnmi-server  "/CN=sonic-gnmi-server"  "DNS:sonic-gnmi-server,DNS:localhost,IP:127.0.0.1"
cert gnmi-admin   "/CN=sonic-admin"
cert gnmi-operator "/CN=sonic-operator"
cert nc-server    "/CN=localhost"          "DNS:localhost,IP:127.0.0.1"
cert nc-client    "/CN=sdnc.bench/O=ONAP/OU=SDNC"
for r in admin operator; do
  mkdir -p certdir/adapter/gnmi/$r
  cp gnmi-$r.crt certdir/adapter/gnmi/$r/client.crt; cp gnmi-$r.key certdir/adapter/gnmi/$r/client.key
  cp ca.crt certdir/adapter/gnmi/$r/trustedCertificates.crt
done
rm -f *.csr *.ext *.srl
echo "PKI ready in $O"
