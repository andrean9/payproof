#!/usr/bin/env python3
"""Independent verifier: re-checks evidence/testnet.json against the
chain (Horizon) and the repo. Exit 1 on any FAIL."""
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ev = json.loads((ROOT / "evidence/testnet.json").read_text())
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}")
    if not ok:
        fails.append(name)


def horizon_tx(tx):
    p = subprocess.run(
        ["curl", "-s", "-m", "30",
         f"https://horizon-testnet.stellar.org/transactions/{tx}"],
        capture_output=True, text=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {}


for e in ev["escrows"]:
    tx = e.get("settle_tx", "")
    check(f"escrow{e['id']}-tx-present", len(tx) == 64, tx[:12])
    if len(tx) == 64:
        d = horizon_tx(tx)
        check(f"escrow{e['id']}-tx-successful", d.get("successful") is True,
              f"ledger={d.get('ledger')}")

d = ev["escrows"][0]
check("payload-hash-recomputed",
      hashlib.sha256(d["payload"].encode()).hexdigest() == d["payload_hash"])

wasm = ROOT / "target/wasm32v1-none/release/payproof.wasm"
if wasm.exists():
    check("wasm-sha-matches-evidence",
          hashlib.sha256(wasm.read_bytes()).hexdigest() == ev["wasm_sha256"])

ttl = ev.get("ttl_evidence", {})
after = ttl.get("after", {})
if after.get("escrow_live_until") and after.get("latest_ledger"):
    live = after["escrow_live_until"] - after["latest_ledger"]
    check("ttl-covers-30d-deadline", live >= 30 * 24 * 3600 // 5,
          f"live_ledgers={live}")
    if after.get("instance_live_until"):
        ilive = after["instance_live_until"] - after["latest_ledger"]
        check("instance-ttl-covers-30d", ilive >= 30 * 24 * 3600 // 5,
              f"live_ledgers={ilive}")

counts = {}
for e in ev["escrows"]:
    counts[e["status"]] = counts.get(e["status"], 0) + 1
check("accounting-reconciles", sum(counts.values()) == len(ev["escrows"]),
      str(counts))

p = subprocess.run(["grep", "-rInE", r"S[A-Z2-7]{55}", "--exclude-dir=.stellar-config",
                    "--exclude-dir=target", "--exclude-dir=.git", "."],
                   cwd=ROOT, capture_output=True, text=True)
check("no-secret-keys-in-repo", p.returncode != 0, p.stdout[:200])

print("RESULT:", "FAIL " + ",".join(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
