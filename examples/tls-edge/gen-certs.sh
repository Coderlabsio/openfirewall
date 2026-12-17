#!/bin/sh
# Self-signed demo certificates, one per site. Use real certificates in production.
set -eu
dir="$(dirname "$0")/openfirewall/certs"
mkdir -p "$dir"
for host in api.localhost www.localhost; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
    -keyout "$dir/$host.key" -out "$dir/$host.pem" 2>/dev/null
done
# The container runs as a non-root user that must be able to read the keys.
chmod 644 "$dir"/*.key
echo "certificates written to $dir"
