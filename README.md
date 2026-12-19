# PayProof — agents pay only for delivered data

**1 Soroban contract · 3 deterministic verdicts · 0 trusted middlemen ·
testnet-live.**

Agent payment tools prove that money moved. They do not prove the buyer
received what was promised. PayProof closes that gap: a buyer agent locks
funds in a Soroban escrow together with the SHA-256 hash of the promised
data payload and a deadline. Every escrow settles in exactly one verdict:

| Verdict | Trigger | Funds |
|---|---|---|
| `DELIVERED` | Seller submits a payload whose hash matches | Released to seller |
| `REFUNDED` | Seller submits a payload whose hash does not match | Returned to buyer immediately |
| `EXPIRED` | Deadline passes with no delivery; anyone triggers | Returned to buyer |

No trusted middleman decides the outcome — the hash and the ledger clock
do. Every verdict is stored on-chain and emitted as an event, so any
third party can audit it.

## Live on Stellar testnet

- Contract: `CBMTY2OWEB6HQLFRUMORGHVRJ5OTMPSE3AM7LQHZYCLC2VQKOZOXYR5T`
  ([explorer](https://stellar.expert/explorer/testnet/contract/CBMTY2OWEB6HQLFRUMORGHVRJ5OTMPSE3AM7LQHZYCLC2VQKOZOXYR5T))
- DELIVERED escrow #1 — tx [`38857aacf1015b3d19c04074be9f1b30d5927ebb2b92589bc63e8d979a2c983b`](https://stellar.expert/explorer/testnet/tx/38857aacf1015b3d19c04074be9f1b30d5927ebb2b92589bc63e8d979a2c983b)
- REFUNDED escrow #2 — tx [`939bd231c397e76f874bbae3bb4af516c94a6446c98e906b07dd9716831a2c6e`](https://stellar.expert/explorer/testnet/tx/939bd231c397e76f874bbae3bb4af516c94a6446c98e906b07dd9716831a2c6e)
- EXPIRED escrow #3 — tx [`3b0d53cbfb91a041b1dfda7b3c46c12da8d49ee79a5fc0c4e1d3eba007888fbb`](https://stellar.expert/explorer/testnet/tx/3b0d53cbfb91a041b1dfda7b3c46c12da8d49ee79a5fc0c4e1d3eba007888fbb)
- Measured settlement (submit → confirmed): 7.2s
- Evidence dashboard: https://andrean9.github.io/payproof/ (source `dashboard/index.html`) — recomputes the delivered
  payload hash in the reader's own browser (self-check badge).
- Raw evidence: `evidence/testnet.json`

Demo escrows lock 1 testnet XLM each (native asset contract). The escrow
contract itself is token-agnostic: `create` takes any SEP-41 token
address, so a stablecoin such as USDC drops in without code changes.

## Run it

Prerequisites: Rust ≥ 1.84 (`rustup target add wasm32v1-none`) and the
Stellar CLI.

```sh
# 1. Contract tests — all three verdicts, double-settle and invalid
#    create rejection, balance assertions.
cargo test

# 2. Build the WASM.
stellar contract build

# 3. Replay the three verdicts on testnet with fresh throwaway
#    identities (friendbot-funded). Writes evidence/testnet.json.
./scripts/demo-testnet.sh

# 4. Re-render the evidence dashboard from the measured evidence.
python3 scripts/render-dashboard.py
```

No secrets in the repo: the demo generates its own testnet identities
into `.stellar-config/` (gitignored). Testnet only — no real funds.

## Contract interface

`contracts/payproof/src/lib.rs` (~170 lines):

- `create(buyer, seller, token, amount, payload_hash, deadline) -> id`
  — buyer-authorized; transfers funds into escrow.
- `deliver(id, payload) -> status` — seller-authorized; SHA-256(payload)
  decides DELIVERED vs REFUNDED.
- `expire(id) -> status` — permissionless after the deadline.
- `get(id) -> Escrow`, `count() -> u64` — read the on-chain receipts.

## Who it is for

Anyone selling data or API responses to agents, and any agent buying
them: the seller is guaranteed payment for correct delivery, the buyer
is guaranteed a refund for garbage or silence, and neither side trusts
the other — or us.

Built during Stellar Hacks: Full Orbit.
