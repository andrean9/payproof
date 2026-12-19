# PayProof — agents pay only for delivered data

**1 Soroban contract · 3 deterministic verdicts · 0 trusted middlemen ·
testnet-live.**

Agent payment tools prove that money moved. They do not prove the buyer
received what was promised. PayProof is a **hash-commitment escrow**: it
enforces the exact commitment both agents signed before funds moved. It
does not judge data quality — no contract can — and it says so plainly.

## How it works

1. **Quote.** The seller agent encrypts the payload off-chain with a
   demo XOR keystream cipher (block *i* = SHA-256(key ‖ i_be32)) —
   a demo cipher, **not AEAD** and not production encryption; it is
   chosen so the contract itself can decrypt during a dispute, and
   integrity comes from the hash commitments below, not an auth tag.
   Only the
   ciphertext to the buyer agent. `quote` records the signed terms
   on-chain: SHA-256(plaintext), SHA-256(ciphertext), SHA-256(key),
   schema id, exact payload length, price, deadline, challenge window.
   Empty or out-of-schema payloads cannot be quoted. The schema check
   is a basic shape check only (length bounds plus first/last byte for
   JSON objects, no NUL bytes for text reports) — it does not parse
   the payload or judge data quality.
2. **Accept.** The buyer agent locks funds under those exact terms.
3. **Deliver.** The seller reveals the key on-chain. The key alone is
   useless to anyone who does not already hold the ciphertext, so the
   payload stays private. Wrong key: immediate `REFUNDED`.
4. **Settle.** The buyer decrypts off-chain and `confirm`s
   (`DELIVERED`), stays silent (`finalize` after the challenge window
   releases funds), or `dispute`s with the ciphertext. The contract
   itself checks the ciphertext hash, decrypts with the revealed key,
   and verifies plaintext hash + schema shape: fraud refunds the buyer,
   a false dispute releases funds to the seller immediately. Disputing
   is the only path that publishes ciphertext — the buyer's choice,
   trading privacy for a refund.
5. **Expire.** Silence past the deadline: anyone triggers `EXPIRED`.

| Verdict | Trigger | Funds |
|---|---|---|
| `DELIVERED` | Key revealed; buyer confirms, window passes, or dispute proves honest | Released to seller |
| `REFUNDED` | Wrong key, or dispute proves fraud | Returned to buyer |
| `EXPIRED` | Deadline passes with no key revealed | Returned to buyer |

## Storage TTL (audit fix)

Every entry point extends the escrow record and contract instance to
cover deadline + challenge window + buffer, capped at the network
maximum. `bump(id)` re-extends permissionlessly for long-lived
escrows. If an entry still archives, protocol 23 automatic restoration
restores it inside the settlement transaction. Tests cover all three:
TTL coverage assertion, permissionless bump, and archived-entry
settlement.

## Live on Stellar testnet

- Contract: `CA2YGUNYJBTJCE4RIETG3EF5EISVS4OZH2PZRGZE7HFGIYVCWUCSLXGC`
  ([explorer](https://stellar.expert/explorer/testnet/contract/CA2YGUNYJBTJCE4RIETG3EF5EISVS4OZH2PZRGZE7HFGIYVCWUCSLXGC))
- WASM SHA-256: `1cb65ad955ce6f40b748b853eb02943198888e75df546fd3d9392e986a029998` (source in this repo builds to it)
- DELIVERED escrow #1 — tx [`96b3463115d936c007bf1c8a77f8352251ac4f67a69773720c0589e249c6b82f`](https://stellar.expert/explorer/testnet/tx/96b3463115d936c007bf1c8a77f8352251ac4f67a69773720c0589e249c6b82f)
- REFUNDED escrow #2 (wrong key) — tx [`7533f8acc6eb219cfd59d6f11148ad72ce205b8fc2e06d6151bd0da3a4b85124`](https://stellar.expert/explorer/testnet/tx/7533f8acc6eb219cfd59d6f11148ad72ce205b8fc2e06d6151bd0da3a4b85124)
- EXPIRED escrow #3 — tx [`1579bb16cdaf93f78db41c0c8635da2985a71fffd5fc27d510a13acf9b0d3396`](https://stellar.expert/explorer/testnet/tx/1579bb16cdaf93f78db41c0c8635da2985a71fffd5fc27d510a13acf9b0d3396)
- REFUNDED escrow #4 (dispute caught fraud) — tx [`73aa5137c0798cc0ecc72aae3871a48a8504c8ac6fb1bd0cb04e6cd332a51785`](https://stellar.expert/explorer/testnet/tx/73aa5137c0798cc0ecc72aae3871a48a8504c8ac6fb1bd0cb04e6cd332a51785)
- PENDING escrow #5 (30-day deadline, `bump` TTL evidence) — tx [`504e51c3032abe22f621de10e5c73fbda1461fe88fa3089800e29f8a59b9d1d7`](https://stellar.expert/explorer/testnet/tx/504e51c3032abe22f621de10e5c73fbda1461fe88fa3089800e29f8a59b9d1d7)
- Measured settlement (submit → confirmed): 12.4s
- Evidence dashboard: https://andrean9.github.io/payproof/ — recomputes
  the delivered payload hash in the reader's own browser.
- Raw evidence: `evidence/manifest.json` (single evidence manifest:
  source commit, contract, WASM hash, 5 escrows = 4 settlements +
  1 pending, TTL evidence), `evidence/testnet.json`,
  `evidence/agent-e2e.log`. Re-verify everything against live chain
  state with `python3 scripts/verify_evidence.py`.

Demo escrows lock 1 testnet XLM each (native asset contract). The
contract is token-agnostic: any SEP-41 token address works, so a
stablecoin such as USDC drops in without code changes.

## Run it

Prerequisites: Rust ≥ 1.84 (`rustup target add wasm32v1-none`), the
Stellar CLI, Python 3.

```sh
# 1. Adversarial test suite: three verdicts, dispute fraud/honest,
#    authorization, double-settle, schema/length/deadline bounds,
#    TTL coverage, bump, archived-entry restoration.
cargo test

# 2. Build the WASM.
stellar contract build

# 3. Replay the full agent flow on testnet (quote → accept → deliver
#    → confirm/refund/expire/dispute/bump) with throwaway identities.
python3 scripts/agent_e2e.py

# 4. Re-render the evidence dashboard from measured evidence.
python3 scripts/render-dashboard.py
```

No secrets in the repo: the demo generates its own testnet identities
into `.stellar-config/` (gitignored). Testnet only — no real funds.
Behind a proxy the CLI cannot traverse, `scripts/rpc-bridge.py`
forwards JSON-RPC locally; the demo starts it automatically.

## Contract interface

`contracts/payproof/src/lib.rs`:

- `quote(buyer, seller, token, amount, payload_hash, ciphertext_hash,
  key_hash, schema_id, payload_len, deadline, challenge_secs) -> id`
  — seller-authorized signed terms.
- `accept(id) -> id` — buyer-authorized; locks funds.
- `deliver(id, key) -> status` — seller-authorized key reveal.
- `confirm(id)`, `finalize(id)`, `dispute(id, ciphertext)`,
  `expire(id)` — settlement paths above.
- `bump(id) -> extend_to` — permissionless TTL maintenance.
- `get(id) -> Escrow`, `count() -> u64` — on-chain receipts.

Schemas (basic shape check only, no parsing): `1` = JSON object
16..=4096 bytes starting `{` and ending `}`, `2` = text report
32..=4096 bytes with no NUL byte. Deadlines up to 180 days;
challenge windows 60s..24h. The demo XOR keystream cipher is not
AEAD; a production deployment should swap in authenticated
encryption off-chain and keep the hash commitments as the on-chain
integrity anchor.

## Who it is for

Anyone selling data or API responses to agents, and any agent buying
them: the seller is guaranteed payment for delivery as committed, the
buyer is guaranteed a refund for fraud, wrong key, or silence, and
neither side trusts the other — or us.

Built during Stellar Hacks: Full Orbit.
