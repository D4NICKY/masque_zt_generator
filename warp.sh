set -euo pipefail

JWT="${1:-}"
DEVICE_NAME="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="$SCRIPT_DIR/config.json"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

API_URL="https://api.cloudflareclient.com"
API_VERSION="v0a4471"
UA_HEADER="User-Agent: WARP for Android"
CFVER_HEADER="CF-Client-Version: a-6.35-4471"
CT_HEADER="Content-Type: application/json; charset=UTF-8"

for bin in curl openssl jq; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Нужен '$bin', установите: sudo apt-get install -y $bin" >&2; exit 1; }
done

if [[ -z "$JWT" ]]; then
  echo "Использование: bash $0 \"<team_jwt>\" [device_name]" >&2
  echo "team_jwt берётся с вашей Zero Trust enrollment-страницы" >&2
  echo "(https://<team-name>.cloudflareaccess.com/warp)." >&2
  exit 1
fi

log() { echo "[*] $*" >&2; }

# ---------- Согласие с Terms of Service Cloudflare ----------
echo "Условия использования Cloudflare: https://www.cloudflare.com/application/terms/" >&2
ANSWER=""
read -r -p "Вы согласны с Terms of Service Cloudflare? [y/N] " ANSWER || true
if [[ ! "$ANSWER" =~ ^[Yy]$ ]]; then
  echo "Без согласия регистрация невозможна. Выход." >&2
  exit 1
fi

# ---------- 1. /reg — создаём аккаунт (models.Registration) ----------
log "Регистрирую аккаунт..."

WG_LIKE_KEY="$(openssl rand -base64 32)"
SERIAL="$(openssl rand -hex 8)"
TOS_TIME="$(date +"%Y-%m-%dT%H:%M:%S.000%:z")"

REG_BODY="$(jq -n \
  --arg key "$WG_LIKE_KEY" \
  --arg tos "$TOS_TIME" \
  --arg serial "$SERIAL" \
  '{key:$key, install_id:"", fcm_token:"", tos:$tos, model:"PC",
    serial_number:$serial, os_version:"", key_type:"curve25519",
    tunnel_type:"wireguard", locale:"en_US"}')"

REG_RESP="$(curl -fsS -X POST "$API_URL/$API_VERSION/reg" \
  -H "$UA_HEADER" -H "$CFVER_HEADER" -H "$CT_HEADER" \
  -H "Connection: Keep-Alive" \
  -H "CF-Access-Jwt-Assertion: $JWT" \
  -d "$REG_BODY")"

DEVICE_ID="$(echo "$REG_RESP" | jq -r '.id // empty')"
ACCESS_TOKEN="$(echo "$REG_RESP" | jq -r '.token // empty')"

if [[ -z "$DEVICE_ID" || -z "$ACCESS_TOKEN" ]]; then
  echo "Регистрация не удалась. Ответ сервера:" >&2
  echo "$REG_RESP" >&2
  exit 1
fi
log "Устройство создано: $DEVICE_ID"

# ---------- 2. Генерируем ECDSA P-256 пару ключей (internal.GenerateEcKeyPair) ----------
log "Генерирую ключ устройства (ECDSA P-256)..."

openssl ecparam -name prime256v1 -genkey -noout -out "$WORKDIR/priv.pem" 2>/dev/null
# SEC1 DER == формат x509.MarshalECPrivateKey в Go
openssl ec -in "$WORKDIR/priv.pem" -outform DER -out "$WORKDIR/priv.der" 2>/dev/null
# PKIX DER == формат x509.MarshalPKIXPublicKey в Go
openssl ec -in "$WORKDIR/priv.pem" -pubout -outform DER -out "$WORKDIR/pub.der" 2>/dev/null

PRIVATE_KEY_B64="$(base64 -w0 "$WORKDIR/priv.der")"
PUB_KEY_B64="$(base64 -w0 "$WORKDIR/pub.der")"

# ---------- 3. PATCH /reg/{id} — энроллим MASQUE-ключ (models.DeviceUpdate) ----------
log "Энроллю ключ на сервере..."

if [[ -n "$DEVICE_NAME" ]]; then
  ENROLL_BODY="$(jq -n --arg key "$PUB_KEY_B64" --arg name "$DEVICE_NAME" \
    '{key:$key, key_type:"secp256r1", tunnel_type:"masque", name:$name}')"
else
  ENROLL_BODY="$(jq -n --arg key "$PUB_KEY_B64" \
    '{key:$key, key_type:"secp256r1", tunnel_type:"masque"}')"
fi

ENROLL_RESP="$(curl -fsS -X PATCH "$API_URL/$API_VERSION/reg/$DEVICE_ID" \
  -H "$UA_HEADER" -H "$CFVER_HEADER" -H "$CT_HEADER" \
  -H "Connection: Keep-Alive" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -d "$ENROLL_BODY")"

PEER_PUBKEY="$(echo "$ENROLL_RESP" | jq -r '.config.peers[0].public_key // empty')"
EP_V4_RAW="$(echo "$ENROLL_RESP" | jq -r '.config.peers[0].endpoint.v4 // empty')"
EP_V6_RAW="$(echo "$ENROLL_RESP" | jq -r '.config.peers[0].endpoint.v6 // empty')"
IPV4="$(echo "$ENROLL_RESP" | jq -r '.config.interface.addresses.v4 // empty')"
IPV6="$(echo "$ENROLL_RESP" | jq -r '.config.interface.addresses.v6 // empty')"

if [[ -z "$PEER_PUBKEY" ]]; then
  echo "Энроллмент не удался. Ответ сервера:" >&2
  echo "$ENROLL_RESP" >&2
  exit 1
fi

# strip ":0" от IPv4-эндпоинта и "[", "]:0" от IPv6 — как в register.go
EP_V4="${EP_V4_RAW%:0}"
EP_V6_TMP="${EP_V6_RAW#\[}"
EP_V6="${EP_V6_TMP%]:0}"

# ---------- 4. Собираем config.json в точности как config.Config в usque ----------
jq -n \
  --arg private_key "$PRIVATE_KEY_B64" \
  --arg endpoint_v4 "$EP_V4" \
  --arg endpoint_v6 "$EP_V6" \
  --arg endpoint_pub_key "$PEER_PUBKEY" \
  --arg id "$DEVICE_ID" \
  --arg access_token "$ACCESS_TOKEN" \
  --arg ipv4 "$IPV4" \
  --arg ipv6 "$IPV6" \
  '{private_key:$private_key, endpoint_v4:$endpoint_v4, endpoint_v6:$endpoint_v6,
    endpoint_h2_v4:"162.159.198.2", endpoint_h2_v6:"",
    endpoint_pub_key:$endpoint_pub_key, id:$id, access_token:$access_token,
    ipv4:$ipv4, ipv6:$ipv6}' > "$CONFIG_FILE"

echo
echo "=== Готово ==="
echo "config file:       $CONFIG_FILE"
echo "private_key:       $PRIVATE_KEY_B64"
echo "endpoint_pub_key:  $PEER_PUBKEY"
echo "access_token:      $ACCESS_TOKEN"
