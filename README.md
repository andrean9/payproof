# PayProof — agents pay only for delivered data

**1 Soroban contract · 3 deterministic verdicts · 0 trusted middlemen ·
testnet-live.**

Agent payment tools prove that money moved. They do not prove the buyer
received what was promised. PayProof is a **hash-commitment escrow**: it
enforces the exact commitment both agents signed before funds moved. It
does not judge data quality — no contract can — and it says so plainly.

## How it works

1. **Quote.** The seller agent encrypts the payload off-chain with
   **ChaCha20-Poly1305 AEAD** (RFC 8439) and sends only the sealed
   ciphertext (ciphertext + 16-byte tag) to the buyer agent. `quote`
   records the signed terms on-chain: SHA-256 of plaintext, sealed
   ciphertext, and key, plus schema id, exact payload length, AEAD
   nonce, one-time request nonce, price, deadline, and challenge window. Empty or
   out-of-schema payloads cannot be quoted.
2. **Accept.** The buyer agent locks funds under those exact terms.
3. **Deliver.** The seller reveals the key on-chain. The key alone is
   useless to anyone who does not already hold the sealed ciphertext,
   so the payload stays private. Wrong key: immediate `REFUNDED`.
4. **Settle.** The buyer AEAD-decrypts off-chain and `confirm`s
   (`DELIVERED`), stays silent (`finalize` after the challenge window
   releases funds), or `dispute`s with the sealed ciphertext. The
   contract itself verifies the ciphertext hash, AEAD-decrypts with
   the revealed key — a tampered ciphertext fails the Poly1305 tag —
   and checks plaintext hash plus the full schema: schema 1 is parsed
   as real JSON in the contract and requires sane `symbol`, `price`,
   and `source` fields. Brace-shaped garbage, missing fields, and
   non-positive prices refund. A false dispute releases funds to the
   seller immediately. Disputing is the only path that publishes
   ciphertext — the buyer's choice, trading privacy for a refund.
5. **Expire.** Silence past the deadline: anyone triggers `EXPIRED`.

| Verdict | Trigger | Funds |
|---|---|---|
| `DELIVERED` | Key revealed; buyer confirms, window passes, or dispute proves honest | Released to seller |
| `REFUNDED` | Wrong key, AEAD tag failure, schema-invalid payload, or dispute proves fraud | Returned to buyer |
| `EXPIRED` | Deadline passes with no key revealed | Returned to buyer |

## x402 adaptor

`scripts/x402_adapter.py` speaks the x402 challenge/retry shape with
v2 header names: `GET /data/xlm-price` → **402** + `PAYMENT-REQUIRED`
(scheme `exact`, network `stellar:testnet`, amount, asset, payTo, and
a PayProof escrow extension carrying the signed quote) → buyer locks
the escrow and retries with `PAYMENT-SIGNATURE` → server verifies the
accept transaction and escrow record on-chain, reveals the AEAD
key on-chain, and returns only the deliver tx with `PAYMENT-RESPONSE`
→ buyer decrypts the ciphertext it already holds, validates the
schema, and confirms. Replay hardening: the payment proof is bound to one escrow, accept tx, buyer, amount, asset, payTo, contract, commitment hash (payload + ciphertext + key hashes + schema id), request hash over method + resource + commitment, and a one-time request nonce bound on-chain in the escrow record (v4) with expiry, a persistent spent-set with TTL (replay still 409 after server restart), and the x402 payment-identifier extension (same id + same fingerprint returns the cached response, same id + different fingerprint is 409); the accept tx is proven to be the accept(escrow) call itself by decoding its envelope, so another SUCCESS transaction is rejected; a proof for another commitment or schema is rejected; the server verifies the on-chain escrow record (PENDING, exact terms) and consumes the proof atomically before delivery, so a replayed PAYMENT-SIGNATURE is rejected 409 and deliver runs at most once (22 replay/binding tests). The HTTP response carries neither the sealed payload nor the key: the buyer already holds the ciphertext from the quote phase and reads the revealed key on-chain. Funds capture only after delivered data
verifies; fraud or silence refunds. Honest scope: self-verified on
Stellar testnet, not a Coinbase facilitator integration.

## Storage TTL

State-changing entry points extend the escrow record and contract
instance to cover deadline + challenge window + buffer, capped at the
network maximum. `bump(id)` re-extends permissionlessly for long-lived
escrows. If an entry still archives, protocol 23 automatic restoration
restores it inside the settlement transaction. Tests cover all three.

## Live on Stellar testnet (v3)

- Contract: `CCKZYJ3PNPGYZYZF7PIGF3K5S6O2T5K3CCJYAYHDG6DPR6CAPMGQXXJM`
  ([explorer](https://stellar.expert/explorer/testnet/contract/CCKZYJ3PNPGYZYZF7PIGF3K5S6O2T5K3CCJYAYHDG6DPR6CAPMGQXXJM))
- WASM SHA-256: `c221561395c921226d7dc9e8b2d81657cd7043c1ad5ccbdbe16f66114a5b091c` (source in this repo builds to it)
- v3 #1 DELIVERED (x402) — tx [`227c15cc583eacac092adeba15e95733ff707b5c6f2387ebb8e68748f6b5d671`](https://stellar.expert/explorer/testnet/tx/227c15cc583eacac092adeba15e95733ff707b5c6f2387ebb8e68748f6b5d671)
- v3 #2 REFUNDED (aead-tamper-dispute) — tx [`c7bb05e80a3dbcb56a3130123c0c5ae6aca9e0306c72387520c32ed3d74465e9`](https://stellar.expert/explorer/testnet/tx/c7bb05e80a3dbcb56a3130123c0c5ae6aca9e0306c72387520c32ed3d74465e9)
- v3 #3 REFUNDED (schema-invalid-dispute) — tx [`67608ce1faeadf49f63285016a74ac1d75c8f6bb58bdc93fe78cb8cc5e3a1e0c`](https://stellar.expert/explorer/testnet/tx/67608ce1faeadf49f63285016a74ac1d75c8f6bb58bdc93fe78cb8cc5e3a1e0c)
- v3 #4 DELIVERED (agent-latency-sample) — tx [`d378ed7b855f321ba5d56a8a968a30d0b90c1aa8871fbed042e82f22b90320c8`](https://stellar.expert/explorer/testnet/tx/d378ed7b855f321ba5d56a8a968a30d0b90c1aa8871fbed042e82f22b90320c8)
- v3 #5 DELIVERED (agent-latency-sample) — tx [`a3c9a49685ba4eb4b74bf0db5fe71a8af22996befd74e61ae824ca72a41ca5cc`](https://stellar.expert/explorer/testnet/tx/a3c9a49685ba4eb4b74bf0db5fe71a8af22996befd74e61ae824ca72a41ca5cc)
- v3 #6 DELIVERED (agent-latency-sample) — tx [`05326bfe40680d36c78ca0cc3a3bc93f500f348cbe9cd7a622860bc8df76cce2`](https://stellar.expert/explorer/testnet/tx/05326bfe40680d36c78ca0cc3a3bc93f500f348cbe9cd7a622860bc8df76cce2)
- v3 #7 DELIVERED (agent-latency-sample) — tx [`8fa6b9af45284c75a13bfff038c74dfa73b7a7fe93f02a48e689a40efeeb29f9`](https://stellar.expert/explorer/testnet/tx/8fa6b9af45284c75a13bfff038c74dfa73b7a7fe93f02a48e689a40efeeb29f9)
- v3 #8 DELIVERED (agent-latency-sample) — tx [`3d757e23a9c606b0a20b3db54ee505b694f97d2ef2bcc3c73909abd3de13a447`](https://stellar.expert/explorer/testnet/tx/3d757e23a9c606b0a20b3db54ee505b694f97d2ef2bcc3c73909abd3de13a447)
- v3 #9 DELIVERED (agent-latency-sample) — tx [`14bb9f6dfa1a699eaa8a794dbf30b35ea7742805ce60c0a35f8fbf5a11e60078`](https://stellar.expert/explorer/testnet/tx/14bb9f6dfa1a699eaa8a794dbf30b35ea7742805ce60c0a35f8fbf5a11e60078)
- v3 #10 EXPIRED (silence-past-deadline) — tx [`597e87b33e192550b81ea541f2a6fe192b5794008ce6b4e4df02e8252bb9c94c`](https://stellar.expert/explorer/testnet/tx/597e87b33e192550b81ea541f2a6fe192b5794008ce6b4e4df02e8252bb9c94c)
- Accounting: 10 escrows = 7 delivered + 2 refunded + 1 expired + 0 pending
- Settlement latency: 7 samples, median 9.63s,
  range 7.11–12.67s
  (confirm submit → confirmed via Stellar CLI, testnet)
- Evidence dashboard: https://andrean9.github.io/payproof/
- Video: https://youtu.be/5fMfkQdxA80 (v2 demo; v3 evidence is on the dashboard)
- Binding v4 proof (separate contract, v3 accounting unchanged):
  contract `CDFIYCAZRCFPZNG6XTCERO5IMZEPSLBXGA6Q7G4AZH3ZQEVANRW5C2JB`, escrow #1 DELIVERED tx
  [`113a135c3d37e50ddc0adf1723504228fbdded96af7a095b6eb2aedc01a6037d`](https://stellar.expert/explorer/testnet/tx/113a135c3d37e50ddc0adf1723504228fbdded96af7a095b6eb2aedc01a6037d) —
  request nonce on-chain exact, accept tx proven to be the
  accept call, persistent spent-set replay 409 after restart,
  payment-identifier cached/conflict. Evidence:
  `evidence/binding-v4.json`, run `python3 scripts/binding_v4_e2e.py`.
- Raw evidence: `evidence/manifest.json`, `evidence/v3.json`,
  `evidence/agent-e2e-v3.log`. Re-verify against live chain state with
  `python3 scripts/verify_evidence.py`.

Demo escrows lock 1 testnet XLM each (native asset contract). The
contract is token-agnostic: any SEP-41 token address works.

v2 evidence (contract `CA2YGUNYJBTJCE4RIETG3EF5EISVS4OZH2PZRGZE7HFGIYVCWUCSLXGC`, 5 escrows = 4 settlements
+ 1 pending, 12.4s single sample) is kept in the manifest and on the
dashboard as history. Its demo cipher and shape-only schema check are
superseded by v3 AEAD and the schema parser.

## Honest limits

- x402 is self-verified on testnet (full payment binding, one-time
  consumption, replay rejected) — NOT a Coinbase facilitator integration.
- The ChaCha20-Poly1305 implementation is custom: RFC 8439 vector and
  Rust/Python differential tested, but NOT independently audited.
- Schema checks JSON shape and required fields only; hash + schema
  prove commitment, delivery, and field sanity — not that data is true.
- No external users yet; market fit is not proven.
- No head-to-head benchmark against OrbitGuard/Tollbooth yet.

## Run it

Prerequisites: Rust ≥ 1.84 (`rustup target add wasm32v1-none`), the
Stellar CLI, Python 3.

```sh
cargo test                                   # 27 contract tests
python3 -m unittest discover -s scripts -p 'test_*.py'  # 28 AEAD/schema/x402-binding
stellar contract build
python3 scripts/agent_e2e_v3.py              # x402 + tamper + schema + latency
python3 scripts/binding_v4_e2e.py            # nonce on-chain + spent-set + payment-id
python3 scripts/render-dashboard.py
python3 scripts/verify_evidence.py
```

No secrets in the repo: demos generate throwaway testnet identities
into `.stellar-config/` (gitignored). Testnet only — no real funds.

## Contract interface

- `quote(buyer, seller, token, amount, payload_hash, ciphertext_hash,
  key_hash, schema_id, payload_len, nonce, request_nonce, deadline,
  challenge_secs)`
- `accept(id)`, `deliver(id, key)`, `confirm(id)`, `finalize(id)`,
  `dispute(id, sealed_ciphertext)`, `expire(id)`, `bump(id)`,
  `get(id)`, `count()`

Schemas: `1` = JSON price report (full parse; required `symbol`
1–16 chars, `price` positive decimal string, `source` 3–64 printable
chars), `2` = UTF-8 text report, no NUL. Deadlines up to 180 days;
challenge windows 60s..24h.

Built during Stellar Hacks: Full Orbit.
