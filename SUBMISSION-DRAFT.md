# PayProof — DoraHacks submission draft (English, ready to paste)

Do not submit without Andrean's word.

## Project name
PayProof

## Tagline
Agents pay only for delivered data: AEAD-sealed, hash-commitment escrow on Stellar with an x402 adaptor.

## Description
PayProof is a hash-commitment escrow for agent payments on Stellar. Honest
framing: it enforces the exact commitment both agents signed before funds
moved; it does not judge data quality.

A seller agent encrypts the payload off-chain with ChaCha20-Poly1305 AEAD
(RFC 8439) and quotes signed terms on-chain: SHA-256 of plaintext, sealed
ciphertext, and key, plus schema id, exact payload length, AEAD nonce,
price, deadline, and challenge window. The buyer locks funds under those
terms. The seller reveals only the key on-chain — useless without the
sealed ciphertext the buyer already holds, so plaintext never touches the
chain. Wrong key refunds immediately. During the challenge window the
buyer decrypts off-chain and confirms, stays silent (finalize releases),
or disputes: the contract itself verifies the Poly1305 tag (tampered
ciphertext refunds), checks the plaintext hash, and parses schema 1 as
real JSON requiring sane symbol/price/source fields (brace-shaped garbage
and missing-field payloads refund). Silence past the deadline expires to
a refund. Every escrow ends DELIVERED, REFUNDED, or EXPIRED, with no
trusted middleman.

An x402 adaptor speaks the HTTP 402 challenge/retry shape: 402 +
PAYMENT-REQUIRED (scheme exact, stellar:testnet, PayProof escrow
extension), buyer locks escrow and retries with PAYMENT-SIGNATURE, server
verifies the accept transaction and escrow record on-chain, reveals
the AEAD key on-chain, returns only the deliver tx with
PAYMENT-RESPONSE, buyer decrypts the ciphertext it already holds,
validates, and confirms. Replay hardening: the payment proof is bound to one escrow, accept tx, buyer, amount, asset, payTo, contract, commitment hash (payload + ciphertext + key hashes + schema id), request hash over method + resource + commitment, and a one-time request nonce bound on-chain in the escrow record (v4) with expiry, a persistent spent-set with TTL (replay still 409 after server restart), and the x402 payment-identifier extension (same id + same fingerprint returns the cached response, same id + different fingerprint is 409); the accept tx is proven to be the accept(escrow) call itself by decoding its envelope, so another SUCCESS transaction is rejected; a proof for another commitment or schema is rejected; the server verifies the on-chain escrow record (PENDING, exact terms) and consumes the proof atomically before delivery, so a replayed PAYMENT-SIGNATURE is rejected 409 and deliver runs at most once (22 replay/binding tests). The HTTP response carries neither the sealed payload nor the key: the buyer already holds the ciphertext from the quote phase and reads the revealed key on-chain. Funds capture only after delivered data verifies. Self-verified
on testnet; not a Coinbase facilitator integration.

Storage TTL is managed on state-changing calls (escrow + instance extended
past deadline + challenge window), `bump` re-extends permissionlessly, and
archived entries auto-restore inside the settlement transaction
(protocol 23). Covered by 27 contract tests plus 28 Python AEAD/schema/x402-replay tests.

Live v3 evidence: 10 escrows = 7 delivered + 2 refunded + 1 expired +
0 pending — x402 DELIVERED, AEAD-tamper REFUNDED, schema-invalid
REFUNDED, silence-past-deadline EXPIRED, and 7 settlement samples with median
9.63s (range 7.11–12.67s,
confirm submit to confirmed, testnet). Honest limits: x402 self-verified, NOT a Coinbase facilitator
integration; custom ChaCha20-Poly1305, RFC/differential tested, NOT
independently audited; schema checks shape/required fields only;
hash + schema do not prove data truth; no external users yet;
no head-to-head benchmark yet.
Binding v4 proof (separate testnet contract CDFIYCAZRCFPZNG6XTCERO5IMZEPSLBXGA6Q7G4AZH3ZQEVANRW5C2JB, v3 accounting
unchanged): escrow #1 DELIVERED tx 113a135c3d37e50ddc0adf1723504228fbdded96af7a095b6eb2aedc01a6037d; request nonce bound on-chain,
accept tx envelope-proven, persistent spent-set replay 409 after
restart, payment-identifier idempotency cached/conflict.
Token-agnostic (any SEP-41; demo locks testnet XLM).

Built during Stellar Hacks: Full Orbit. Runs on Stellar testnet.
Contract ID: CCKZYJ3PNPGYZYZF7PIGF3K5S6O2T5K3CCJYAYHDG6DPR6CAPMGQXXJM
WASM SHA-256: c221561395c921226d7dc9e8b2d81657cd7043c1ad5ccbdbe16f66114a5b091c
Transactions: #1 DELIVERED 227c15cc583eacac092adeba15e95733ff707b5c6f2387ebb8e68748f6b5d671 · #2 REFUNDED c7bb05e80a3dbcb56a3130123c0c5ae6aca9e0306c72387520c32ed3d74465e9 · #3 REFUNDED 67608ce1faeadf49f63285016a74ac1d75c8f6bb58bdc93fe78cb8cc5e3a1e0c · #4 DELIVERED d378ed7b855f321ba5d56a8a968a30d0b90c1aa8871fbed042e82f22b90320c8 · #5 DELIVERED a3c9a49685ba4eb4b74bf0db5fe71a8af22996befd74e61ae824ca72a41ca5cc · #6 DELIVERED 05326bfe40680d36c78ca0cc3a3bc93f500f348cbe9cd7a622860bc8df76cce2 · #7 DELIVERED 8fa6b9af45284c75a13bfff038c74dfa73b7a7fe93f02a48e689a40efeeb29f9 · #8 DELIVERED 3d757e23a9c606b0a20b3db54ee505b694f97d2ef2bcc3c73909abd3de13a447 · #9 DELIVERED 14bb9f6dfa1a699eaa8a794dbf30b35ea7742805ce60c0a35f8fbf5a11e60078 · #10 EXPIRED 597e87b33e192550b81ea541f2a6fe192b5794008ce6b4e4df02e8252bb9c94c
Repository: https://github.com/andrean9/payproof
Dashboard: https://andrean9.github.io/payproof/
Video: https://youtu.be/5fMfkQdxA80 (v2 demo; v3 evidence is on the dashboard)
Run instructions: see README — `cargo test`, then
`python3 scripts/agent_e2e_v3.py` replays x402 + tamper + schema + latency.
