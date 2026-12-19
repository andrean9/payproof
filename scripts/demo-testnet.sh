#!/usr/bin/env bash
# PayProof testnet demo: deploy the escrow contract and replay all three
# verdicts (DELIVERED / REFUNDED / EXPIRED) with real testnet transactions.
# Testnet only. Creates fresh throwaway identities; never touches mainnet
# or any real wallet. Evidence JSON is written to evidence/testnet.json.
set -euo pipefail
cd "$(dirname "$0")/.."

export PATH="$HOME/.cargo/bin:$HOME/.cache/payproof-toolchain:$PATH"
# Isolate CLI identities (secrets) inside the project, gitignored.
export XDG_CONFIG_HOME="$PWD/.stellar-config"
mkdir -p "$XDG_CONFIG_HOME" evidence
chmod 700 "$XDG_CONFIG_HOME"

NET=${PAYPROOF_NETWORK:-testnet}
TOKEN=$(stellar contract id asset --asset native --network testnet)
AMOUNT=10000000 # 1 XLM in stroops

for who in buyer seller; do
  if ! stellar keys address "$who" >/dev/null 2>&1; then
    stellar keys generate "$who" --network testnet >/dev/null
  fi
  # Friendbot via curl (works behind proxies where the CLI cannot).
  curl -s "https://friendbot.stellar.org/?addr=$(stellar keys address "$who")" >/dev/null || true
done
BUYER=$(stellar keys address buyer)
SELLER=$(stellar keys address seller)
echo "buyer=$BUYER"
echo "seller=$SELLER"
echo "token=$TOKEN"

stellar contract build >/dev/null
WASM=target/wasm32v1-none/release/payproof.wasm
CONTRACT_ID=$(stellar contract deploy --wasm "$WASM" --source-account buyer --network $NET 2>evidence/deploy.log)
echo "contract=$CONTRACT_ID"

invoke() { # source fn args... ; prints stdout, logs to stderr file $LOG
  local source=$1; shift
  stellar contract invoke --id "$CONTRACT_ID" --source-account "$source" \
    --network $NET -- "$@" 2>>"$LOG"
}
txhash() { grep -oiE '[0-9a-f]{64}' "$1" | tail -1; }
sha() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
hex() { printf %s "$1" | od -An -tx1 | tr -d ' \n'; }

NOW=$(date +%s)
DEADLINE=$((NOW + 3600))

# --- Escrow 1: DELIVERED -------------------------------------------------
PAYLOAD1='{"symbol":"XLM","price":"0.42","source":"payproof-demo"}'
HASH1=$(sha "$PAYLOAD1")
LOG=evidence/create1.log; : >"$LOG"
ID1=$(invoke buyer create --buyer "$BUYER" --seller "$SELLER" --token "$TOKEN" \
  --amount $AMOUNT --payload_hash "$HASH1" --deadline $DEADLINE)
LOG=evidence/deliver1.log; : >"$LOG"
T0=$(date +%s.%N)
STATUS1=$(invoke seller deliver --id "$ID1" --payload "$(hex "$PAYLOAD1")")
T1=$(date +%s.%N)
SETTLE=$(python3 -c "print(f'{$T1-$T0:.1f}')")
TX1=$(txhash evidence/deliver1.log)
echo "escrow $ID1 status=$STATUS1 tx=$TX1 settle=${SETTLE}s"

# --- Escrow 2: REFUNDED (wrong payload) ----------------------------------
HASH2=$(sha 'promised-premium-data')
LOG=evidence/create2.log; : >"$LOG"
ID2=$(invoke buyer create --buyer "$BUYER" --seller "$SELLER" --token "$TOKEN" \
  --amount $AMOUNT --payload_hash "$HASH2" --deadline $DEADLINE)
LOG=evidence/deliver2.log; : >"$LOG"
STATUS2=$(invoke seller deliver --id "$ID2" --payload "$(hex 'empty-garbage')")
TX2=$(txhash evidence/deliver2.log)
echo "escrow $ID2 status=$STATUS2 tx=$TX2"

# --- Escrow 3: EXPIRED (silence past deadline) ---------------------------
HASH3=$(sha 'never-arrives')
LOG=evidence/create3.log; : >"$LOG"
ID3=$(invoke buyer create --buyer "$BUYER" --seller "$SELLER" --token "$TOKEN" \
  --amount $AMOUNT --payload_hash "$HASH3" --deadline $(( $(date +%s) + 20 )))
echo "waiting for escrow $ID3 deadline…"
sleep 30
LOG=evidence/expire3.log; : >"$LOG"
STATUS3=$(invoke buyer expire --id "$ID3")
TX3=$(txhash evidence/expire3.log)
echo "escrow $ID3 status=$STATUS3 tx=$TX3"

python3 - "$CONTRACT_ID" "$TOKEN" "$BUYER" "$SELLER" "$SETTLE" \
  "$ID1" "$STATUS1" "$HASH1" "$TX1" "$PAYLOAD1" \
  "$ID2" "$STATUS2" "$HASH2" "$TX2" \
  "$ID3" "$STATUS3" "$HASH3" "$TX3" <<'PY'
import json, sys
a = sys.argv[1:]
ev = {
  "network": "testnet",
  "contract_id": a[0], "token": a[1], "buyer": a[2], "seller": a[3],
  "settle_seconds": float(a[4]),
  "escrows": [
    {"id": int(a[5]), "status": int(a[6]), "payload_hash": a[7],
     "settle_tx": a[8], "payload": a[9], "amount": "1 XLM"},
    {"id": int(a[10]), "status": int(a[11]), "payload_hash": a[12],
     "settle_tx": a[13], "amount": "1 XLM"},
    {"id": int(a[14]), "status": int(a[15]), "payload_hash": a[16],
     "settle_tx": a[17], "amount": "1 XLM"},
  ],
}
open("evidence/testnet.json", "w").write(json.dumps(ev, indent=2) + "\n")
print(json.dumps(ev, indent=2))
PY
