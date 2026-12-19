#!/usr/bin/env python3
"""Independent verifier for PayProof v3 evidence (v2 = labelled history).

Primary identity is v3: manifest contract/WASM/10 escrows/median are
re-checked against live Soroban RPC (tx status + events, contract
instance executable + counter, WASM code entry, ledger TTL via
getLedgerEntries) and against dashboard/README/submission sync.
History v2 transactions are re-checked as history only.
Exit 1 on any FAIL. Requires curl + Stellar CLI for XDR encode/decode.
"""
import base64
import hashlib
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
mf = json.loads((ROOT / "evidence/manifest.json").read_text())
v3ev = json.loads((ROOT / "evidence/v3.json").read_text())
hist = mf["history_v2"]
hist_ev = json.loads((ROOT / "evidence/testnet.json").read_text())
v4 = mf["binding_v4"]
v4ev = json.loads((ROOT / "evidence/binding-v4.json").read_text())
CONTRACT = mf["contract_id"]
RPC = os.environ.get("PAYPROOF_RPC_URL", "https://soroban-testnet.stellar.org")
STELLAR = (os.environ.get("PAYPROOF_STELLAR_BIN") or shutil.which("stellar")
           or str(pathlib.Path.home() / ".cache/payproof-toolchain/stellar"))
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}")
    if not ok:
        fails.append(name)


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params}).encode()
    p = subprocess.run(["curl", "-s", "-m", "60", "-X", "POST", RPC,
                        "-H", "Content-Type: application/json",
                        "--data-binary", "@-"],
                       input=body, capture_output=True)
    try:
        return json.loads(p.stdout).get("result", {})
    except (json.JSONDecodeError, AttributeError):
        return {}


def xdr_encode(type_name, obj):
    p = subprocess.run([STELLAR, "xdr", "encode", "--type", type_name,
                        json.dumps(obj)], capture_output=True, text=True)
    return p.stdout.strip()


def xdr_decode(type_name, b64):
    p = subprocess.run([STELLAR, "xdr", "decode", "--type", type_name, b64],
                       capture_output=True, text=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {}


def tx_events(result, contract):
    flat = []
    for x in result.get("events", {}).get("contractEventsXdr", []):
        flat += x if isinstance(x, list) else [x]
    events = [xdr_decode("ContractEvent", x) for x in flat]
    return [e for e in events if e.get("contract_id") == contract]


def has_event(events, topic, escrow_id):
    return any(
        (t := e["body"]["v0"]["topics"]) and t[0].get("symbol") == topic
        and len(t) > 1 and t[1].get("u64") == str(escrow_id)
        for e in events)


# --- G2: manifest primary identity is v3, v2 separate history -------------
check("manifest-version-v3", mf["version"] == "v3")
check("manifest-contract-v3", CONTRACT == v3ev["contract_id"], CONTRACT)
check("manifest-wasm-v3", mf["wasm_sha256"] == v3ev["wasm_sha256"],
      mf["wasm_sha256"][:16])
check("manifest-source-commit-v3",
      mf["source_commit"] == "e78d4599279e88e0c6d95743b3cf2e5b4c2a2c5c")
check("manifest-accounting-v3",
      mf["escrows_total"] == 10 and mf["settlements"] == 10
      and mf["pending"] == 0 and len(mf["escrows"]) == 10,
      mf["accounting"])
stats = mf["settlement_stats"]
check("manifest-median-recomputed",
      stats["n"] == len(stats["samples"]) >= 5
      and abs(statistics.median(stats["samples"])
              - stats["median_seconds"]) < 1e-9
      and mf["median_seconds"] == stats["median_seconds"] == 9.63,
      f"n={stats['n']} median={stats['median_seconds']}s")
for m, e in zip(mf["escrows"], v3ev["escrows"]):
    check(f"manifest-v3-escrow{m['id']}-matches-evidence",
          m["settle_tx"] == e["settle_tx"] and m["verdict"] == e["verdict"])
check("manifest-history-v2-separate",
      hist["contract_id"] == hist_ev["contract_id"]
      and hist["contract_id"] != CONTRACT
      and hist["escrows_total"] == 5 and len(hist["escrows"]) == 5
      and "history" in hist["label"], hist["contract_id"])
check("manifest-binding-v4-matches-evidence",
      v4["contract_id"] == v4ev["contract_id"]
      and v4["settle_tx"] == v4ev["settle_tx"]
      and v4["request_nonce"] == v4ev["request_nonce"]
      and all(v4ev["checks"].values()), v4["contract_id"])
check("manifest-video-v2-demo-honest",
      mf["video"]["url"] == "https://youtu.be/5fMfkQdxA80"
      and "v2 demo" in mf["video"]["label"])

# --- G1/G3: artifact sync, hero is v3 only --------------------------------
V1 = "CBMTY2OWEB6HQLFRUMORGHVRJ5OTMPSE3AM7LQHZYCLC2VQKOZOXYR5T"
for rel in ("dashboard/index.html", "docs/index.html"):
    text = (ROOT / rel).read_text()
    hero = text.split("</header>")[0]
    check(f"hero-{rel}-contract-v3", CONTRACT in hero)
    check(f"hero-{rel}-median-9.63", "9.63s" in hero)
    check(f"hero-{rel}-10-escrows", "10 escrows" in hero)
    check(f"hero-{rel}-no-v2-contract", hist["contract_id"] not in hero)
    check(f"hero-{rel}-no-v2-12.4s", "12.4" not in hero)
    check(f"sync-{rel}-all-10-v3-tx",
          all(e["settle_tx"] in text for e in mf["escrows"]))
    check(f"sync-{rel}-history-v2-labelled",
          "History" in text and hist["contract_id"] in text
          and all(e["tx"] in text for e in hist["escrows"]))
    check(f"sync-{rel}-video-v2-demo",
          "youtu.be/5fMfkQdxA80" in text and "v2 demo" in text)
    check(f"sync-{rel}-no-v1", V1 not in text)
for rel in ("README.md", "SUBMISSION-DRAFT.md"):
    text = (ROOT / rel).read_text()
    check(f"sync-{rel}-contract-v3", CONTRACT in text)
    check(f"sync-{rel}-median-9.63", "9.63" in text)
    check(f"sync-{rel}-all-10-v3-tx",
          all(e["settle_tx"] in text for e in mf["escrows"]))
    check(f"sync-{rel}-video-v2-demo",
          "youtu.be/5fMfkQdxA80" in text and "v2 demo" in text)
    check(f"sync-{rel}-no-v1", V1 not in text)
    check(f"sync-{rel}-binding-v4",
          v4["contract_id"] in text and v4["settle_tx"] in text)
tmpl = (ROOT / "dashboard/template.html").read_text()
check("sync-template-no-v1-no-hardcoded-v2-hero",
      V1 not in tmpl and hist["contract_id"] not in tmpl
      and "__CONTRACT_ID__" in tmpl)

# AEAD full RFC vector + differential vector present in both test suites.
for rel in ("contracts/payproof/src/aead.rs", "scripts/test_payproof_crypto.py"):
    text = (ROOT / rel).read_text()
    check(f"aead-vector-{rel}",
          "1ae10b594f09e26a7e902ecbd0600691" in text
          and "90843e1efbf637957b01b38587a44a1ddee469dadfee859732bafcff6ae"
          in text)

# --- G3: v3 transactions, events, instance, WASM, TTL via RPC -------------
for e in mf["escrows"]:
    r = rpc("getTransaction", {"hash": e["settle_tx"]})
    check(f"v3-escrow{e['id']}-tx-success",
          r.get("status") == "SUCCESS", f"ledger={r.get('ledger')}")
    check(f"v3-escrow{e['id']}-ledger-matches",
          r.get("ledger") == e["ledger"], str(r.get("ledger")))
    check(f"v3-escrow{e['id']}-event-{e['event_topic']}-on-v3",
          has_event(tx_events(r, CONTRACT), e["event_topic"], e["id"]))

keys = [
    xdr_encode("LedgerKey", {"contract_data": {
        "contract": CONTRACT, "key": {"ledger_key_contract_instance": None},
        "durability": "persistent"}}),
    xdr_encode("LedgerKey", {"contract_code": {"hash": mf["wasm_sha256"]}}),
] + [
    xdr_encode("LedgerKey", {"contract_data": {
        "contract": CONTRACT,
        "key": {"vec": [{"symbol": "Escrow"}, {"u64": str(i)}]},
        "durability": "persistent"}})
    for i in range(1, 11)
]
check("v3-ledger-keys-encoded", all(keys))
res = rpc("getLedgerEntries", {"keys": keys})
latest = res.get("latestLedger") or 0
entries = res.get("entries", [])
check("v3-ledger-entries-found", len(entries) == 12,
      f"latest={latest} entries={len(entries)}")
if len(entries) == 12:
    inst, code, esc_entries = entries[0], entries[1], entries[2:]
    inst_data = xdr_decode("LedgerEntryData", inst["xdr"]).get(
        "contract_data", {})
    check("v3-instance-on-contract",
          inst_data.get("contract") == CONTRACT)
    instance = inst_data.get("val", {}).get("contract_instance", {})
    check("v3-instance-executable-wasm-hash",
          instance.get("executable", {}).get("wasm") == mf["wasm_sha256"],
          str(instance.get("executable"))[:80])
    storage = {i["key"]["vec"][0].get("symbol"): i["val"]
               for i in instance.get("storage", [])}
    check("v3-instance-counter-10",
          storage.get("Counter", {}).get("u64") == "10",
          f"counter={storage.get('Counter')}")
    raw = base64.b64decode(code["xdr"])
    check("v3-wasm-code-entry-on-chain",
          bytes.fromhex(mf["wasm_sha256"]) in raw and len(raw) > 1000,
          f"entry_bytes={len(raw)}")
    ttl = mf["ttl_evidence"]
    check("v3-ttl-instance",
          (inst.get("liveUntilLedgerSeq") or 0)
          >= ttl["instance_live_until_ledger"] > latest,
          f"live_until={inst.get('liveUntilLedgerSeq')} latest={latest}")
    check("v3-ttl-wasm-code",
          (code.get("liveUntilLedgerSeq") or 0)
          >= ttl["wasm_code_live_until_ledger"] > latest,
          f"live_until={code.get('liveUntilLedgerSeq')}")
    for i, entry in enumerate(esc_entries, start=1):
        data = xdr_decode("LedgerEntryData", entry["xdr"]).get(
            "contract_data", {})
        check(f"v3-ttl-escrow{i}",
              data.get("contract") == CONTRACT
              and (entry.get("liveUntilLedgerSeq") or 0)
              >= ttl["escrow_live_until_ledger"][str(i)] > latest,
              f"live_until={entry.get('liveUntilLedgerSeq')}")

# --- binding v4 proof tx + event on its own contract -----------------------
r = rpc("getTransaction", {"hash": v4["settle_tx"]})
check("v4-settle-tx-success", r.get("status") == "SUCCESS",
      f"ledger={r.get('ledger')}")
check("v4-settle-ledger-matches", r.get("ledger") == v4["ledger"])
check("v4-delivered-event-on-v4",
      has_event(tx_events(r, v4["contract_id"]), "delivered",
                v4["escrow_id"]))
r = rpc("getTransaction", {"hash": v4["accept_tx"]})
check("v4-accept-tx-success", r.get("status") == "SUCCESS",
      f"ledger={r.get('ledger')}")

# --- history v2 transactions still reconcile as history --------------------
for e in hist["escrows"]:
    r = rpc("getTransaction", {"hash": e["tx"]})
    check(f"history-v2-escrow{e['id']}-tx-success",
          r.get("status") == "SUCCESS" and r.get("ledger") == e["ledger"],
          f"ledger={r.get('ledger')}")
    if e["event_topic"]:
        check(f"history-v2-escrow{e['id']}-event",
              has_event(tx_events(r, hist["contract_id"]),
                        e["event_topic"], e["id"]))

# --- local WASM + secrets ---------------------------------------------------
wasm = ROOT / "target/wasm32v1-none/release/payproof.wasm"
if wasm.exists():
    check("local-wasm-sha-matches-v4-deployment",
          hashlib.sha256(wasm.read_bytes()).hexdigest()
          == v4["wasm_sha256"])
else:
    print("SKIP local-wasm-sha (not built; run `stellar contract build`)")
p = subprocess.run(["grep", "-rInE", r"S[A-Z2-7]{55}",
                    "--exclude-dir=.stellar-config", "--exclude-dir=target",
                    "--exclude-dir=.git", "."],
                   cwd=ROOT, capture_output=True, text=True)
check("no-secret-keys-in-repo", p.returncode != 0, p.stdout[:200])

print("RESULT:", "FAIL " + ",".join(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
