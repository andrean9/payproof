# PayProof — DoraHacks submission draft (English, ready to paste)

Do not submit without Andrean's word.

## Project name
PayProof

## Tagline
Agents pay only for delivered data: hash-commitment escrow on Stellar, payload stays encrypted off-chain.

## Description
PayProof is a hash-commitment escrow for agent payments on Stellar. Honest
framing: it enforces the exact commitment both agents signed before funds
moved; it does not judge data quality.

A seller agent encrypts the payload off-chain with a demo XOR
keystream cipher (not AEAD, not production encryption — chosen so the
contract can decrypt in a dispute; integrity comes from the hash
commitments) and quotes signed terms
on-chain: SHA-256 of plaintext, ciphertext, and key, plus schema id, exact
payload length, price, deadline, and challenge window. Empty or
out-of-schema payloads cannot be quoted. The buyer agent locks funds under
those terms. The seller reveals only the key on-chain — useless without
the ciphertext the buyer already holds, so plaintext never touches the
chain. Wrong key refunds immediately. During the challenge window the
buyer decrypts off-chain and confirms, stays silent (finalize releases),
or disputes: the contract itself decrypts and checks plaintext hash and
schema shape (a basic shape check only: length bounds and edge bytes,
no parsing, no data-quality judgement), refunding fraud and releasing
honest payloads. Silence past
the deadline expires to a refund. Every escrow ends DELIVERED, REFUNDED,
or EXPIRED, with no trusted middleman.

Storage TTL is managed on every call (escrow + instance extended past
deadline + challenge window), `bump` re-extends permissionlessly, and
archived entries auto-restore inside the settlement transaction
(protocol 23) — all covered by a 17-test adversarial suite.

All paths are live on testnet: DELIVERED, REFUNDED (wrong key), EXPIRED,
REFUNDED (dispute caught fraud), plus a 30-day escrow with bump TTL
evidence. The evidence dashboard recomputes the delivered payload hash in
the reader's own browser. Token-agnostic (any SEP-41; demo locks testnet
XLM, a stablecoin drops in unchanged).

Built during Stellar Hacks: Full Orbit. Runs on Stellar testnet.
Contract ID: CA2YGUNYJBTJCE4RIETG3EF5EISVS4OZH2PZRGZE7HFGIYVCWUCSLXGC
WASM SHA-256: 1cb65ad955ce6f40b748b853eb02943198888e75df546fd3d9392e986a029998
Transactions: DELIVERED 96b3463115d936c007bf1c8a77f8352251ac4f67a69773720c0589e249c6b82f · REFUNDED 7533f8acc6eb219cfd59d6f11148ad72ce205b8fc2e06d6151bd0da3a4b85124 · EXPIRED 1579bb16cdaf93f78db41c0c8635da2985a71fffd5fc27d510a13acf9b0d3396 · DISPUTE-REFUNDED 73aa5137c0798cc0ecc72aae3871a48a8504c8ac6fb1bd0cb04e6cd332a51785 · BUMP 504e51c3032abe22f621de10e5c73fbda1461fe88fa3089800e29f8a59b9d1d7
Repository: https://github.com/andrean9/payproof
Dashboard: https://andrean9.github.io/payproof/
Run instructions: see README — clone, `cargo test`, then
`python3 scripts/agent_e2e.py` replays the agent flow on testnet.
