# PayProof — DoraHacks submission draft (English, ready to paste)

Do not submit without Andrean's word. Placeholders are filled from
measured testnet evidence before proposing submit.

## Project name
PayProof

## Tagline
Agents pay only for delivered data: Soroban escrow refunds automatically when the promised payload never arrives.

## Description
PayProof is a delivery-verified escrow for agent payments on Stellar.

Agent payment tools prove that money moved. They do not prove the buyer
received what was promised. PayProof closes that gap with one Soroban
escrow contract on testnet: a buyer agent locks funds together with the
SHA-256 hash of the promised data payload and a deadline. When the
seller delivers a payload whose hash matches, the contract releases the
funds and writes an on-chain receipt. If the payload hash does not
match, or the deadline passes in silence, the buyer is refunded
automatically.

Every escrow ends in one of three deterministic verdicts — DELIVERED,
REFUNDED, or EXPIRED — with no trusted middleman deciding the outcome.
All three verdicts are live on testnet, and the evidence dashboard
re-computes the delivered payload hash in the reader's own browser, so
anyone can verify a verdict without trusting us.

The contract is token-agnostic (any SEP-41 token; the demo locks testnet
XLM, a stablecoin drops in unchanged) and small enough to audit in one
sitting, with a test suite covering all three verdicts, double-settle
rejection, and invalid-create rejection.

Built during Stellar Hacks: Full Orbit. Runs on Stellar testnet.
Contract ID: CBMTY2OWEB6HQLFRUMORGHVRJ5OTMPSE3AM7LQHZYCLC2VQKOZOXYR5T
Example transactions: DELIVERED 38857aacf1015b3d19c04074be9f1b30d5927ebb2b92589bc63e8d979a2c983b · REFUNDED 939bd231c397e76f874bbae3bb4af516c94a6446c98e906b07dd9716831a2c6e · EXPIRED 3b0d53cbfb91a041b1dfda7b3c46c12da8d49ee79a5fc0c4e1d3eba007888fbb
Repository: https://github.com/andrean9/payproof
Run instructions: see README — clone, `cargo test`, then
`./scripts/demo-testnet.sh` replays the three verdicts on testnet.
