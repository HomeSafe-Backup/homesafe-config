#!/usr/bin/env bash
# Signs server-config.json with the HomeSafe license private key.
# Usage: ./sign.sh /path/to/private.pem   (writes server-config.sig next to the JSON)
set -euo pipefail
KEY="${1:?Usage: ./sign.sh /path/to/private.pem}"
DIR="$(cd "$(dirname "$0")" && pwd)"
python3 -m json.tool "$DIR/server-config.json" >/dev/null   # refuse to sign broken JSON
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$DIR/server-config.json" | base64 -w0 > "$DIR/server-config.sig"
echo "Signed. Commit server-config.json AND server-config.sig together."
