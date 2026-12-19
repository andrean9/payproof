#!/usr/bin/env bash
# PayProof testnet demo: full agent flow (quote/accept/deliver/settle).
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/agent_e2e.py
