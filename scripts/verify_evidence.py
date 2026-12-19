#!/usr/bin/env python3
"""Independent verifier for PayProof v2 + v3 evidence.

Re-checks evidence/manifest.json + evidence/testnet.json against live
chain state (Soroban RPC) and the public artifacts in this repo:
transaction status and contract events, contract instance (executable
WASM hash + counter), WASM code entry, and ledger TTL read directly
via getLedgerEntries. Exit 1 on any FAIL.

Requires: curl, and the Stellar CLI for XDR encode/decode
(PAYPROOF_STELLAR_BIN overrides the binary path).
"""
import base64
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ev = json.loads((ROOT / "evidence/testnet.json").read_text())
mf = json.loads((ROOT / "evidence/manifest.json").read_text())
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


# --- manifest <-> evidence consistency -------------------------------------
check("manifest-contract-matches-evidence",
      CONTRACT == ev["contract_id"], CONTRACT)
check("manifest-wasm-matches-evidence",
      mf["wasm_sha256"] == ev["wasm_sha256"], mf["wasm_sha256"][:16])
check("manifest-accounting",
      mf["escrows_total"] == 5 and mf["settlements"] == 4
      and mf["pending"] == 1 and len(mf["escrows"]) == 5
      and len(ev["escrows"]) == 5, mf["accounting"])
check("manifest-settle-seconds", mf["settle_seconds_measured"] == 12.4
      and ev["settle_seconds"] == 12.4, "12.4s")
for m, e in zip(mf["escrows"], ev["escrows"]):
    check(f"manifest-escrow{m['id']}-tx-matches-evidence",
          m["tx"] == e["settle_tx"] and m["verdict"] == e["verdict"])

# --- public artifacts synced to v2 -----------------------------------------
V1 = "CBMTY2OWEB6HQLFRUMORGHVRJ5OTMPSE3AM7LQHZYCLC2VQKOZOXYR5T"
for rel in ("README.md", "SUBMISSION-DRAFT.md", "dashboard/index.html",
            "docs/index.html"):
    text = (ROOT / rel).read_text()
    # v2 contract kept as history in README/dashboard; submission leads v3.
    check(f"sync-{rel}-contract-v2-history",
          CONTRACT in text or rel == "SUBMISSION-DRAFT.md")
    check(f"sync-{rel}-no-v1-contract", V1 not in text)
    check(f"sync-{rel}-no-stale-7.2s", "7.2s" not in text)
    check(f"sync-{rel}-v3-aead", "ChaCha20-Poly1305" in text)
    check(f"sync-{rel}-v3-x402", "x402" in text)
    check(f"sync-{rel}-no-demo-cipher-claim",
          "demo XOR" not in text and "basic shape" not in text)
for rel in ("README.md", "dashboard/index.html", "docs/index.html"):
    check(f"sync-{rel}-12.4s", "12.4" in (ROOT / rel).read_text())
for rel in ("dashboard/index.html", "docs/index.html"):
    text = (ROOT / rel).read_text()
    check(f"sync-{rel}-5-escrows", "5 escrows" in text)
    check(f"sync-{rel}-accounting-4-plus-1",
          "4 settlements" in text and "1 pending" in text)
    check(f"sync-{rel}-all-5-tx-present",
          all(m["tx"] in text for m in mf["escrows"]))
tmpl = (ROOT / "dashboard/template.html").read_text()
check("sync-template-no-v1-contract", V1 not in tmpl)
check("sync-template-no-stale-7.2s", "7.2s" not in tmpl)
check("sync-template-accounting-placeholders",
      "__N_SETTLEMENTS__ settlements" in tmpl and "__N_PENDING__ pending" in tmpl)

# --- transactions: status + contract events on v2 --------------------------
for m in mf["escrows"]:
    r = rpc("getTransaction", {"hash": m["tx"]})
    check(f"escrow{m['id']}-tx-status-success",
          r.get("status") == "SUCCESS", f"ledger={r.get('ledger')}")
    check(f"escrow{m['id']}-tx-ledger-matches-manifest",
          r.get("ledger") == m["ledger"], str(r.get("ledger")))
    flat = []
    for x in r.get("events", {}).get("contractEventsXdr", []):
        flat += x if isinstance(x, list) else [x]
    events = [xdr_decode("ContractEvent", x) for x in flat]
    mine = [e for e in events if e.get("contract_id") == CONTRACT]
    if m["event_topic"]:
        topics = [e["body"]["v0"]["topics"] for e in mine]
        ok = any(t and t[0].get("symbol") == m["event_topic"]
                 and len(t) > 1 and t[1].get("u64") == str(m["id"])
                 for t in topics)
        check(f"escrow{m['id']}-event-{m['event_topic']}-on-v2", ok,
              f"events_on_v2={len(mine)}")
    else:
        check(f"escrow{m['id']}-bump-tx-no-verdict-event", mine == [],
              "bump emits no verdict event; pending proven via ledger entry")

# --- ledger entries: escrow #5, instance, WASM code, TTL -------------------
keys = [
    xdr_encode("LedgerKey", {"contract_data": {
        "contract": CONTRACT,
        "key": {"vec": [{"symbol": "Escrow"}, {"u64": "5"}]},
        "durability": "persistent"}}),
    xdr_encode("LedgerKey", {"contract_data": {
        "contract": CONTRACT, "key": {"ledger_key_contract_instance": None},
        "durability": "persistent"}}),
    xdr_encode("LedgerKey", {"contract_code": {"hash": mf["wasm_sha256"]}}),
]
check("ledger-keys-encoded", all(keys))
res = rpc("getLedgerEntries", {"keys": keys})
latest = res.get("latestLedger") or 0
entries = res.get("entries", [])
check("ledger-entries-found", len(entries) == 3,
      f"latest={latest} entries={len(entries)}")
if len(entries) == 3:
    esc, inst, code = entries
    esc_data = xdr_decode("LedgerEntryData", esc["xdr"]).get("contract_data", {})
    esc_map = {i["key"].get("symbol"): i["val"]
               for i in esc_data.get("val", {}).get("map", [])}
    check("escrow5-entry-on-v2", esc_data.get("contract") == CONTRACT)
    check("escrow5-status-pending",
          esc_map.get("status", {}).get("u32") == 0,
          f"status={esc_map.get('status')}")
    check("escrow5-deadline-30d",
          esc_map.get("deadline", {}).get("u64") == str(
              mf["escrows"][4]["deadline_unix"]),
          f"deadline={esc_map.get('deadline')}")

    inst_data = xdr_decode("LedgerEntryData", inst["xdr"]).get(
        "contract_data", {})
    instance = inst_data.get("val", {}).get("contract_instance", {})
    check("instance-executable-wasm-hash",
          instance.get("executable", {}).get("wasm") == mf["wasm_sha256"],
          str(instance.get("executable"))[:80])
    storage = {i["key"]["vec"][0].get("symbol"): i["val"]
               for i in instance.get("storage", [])}
    check("instance-counter-5",
          storage.get("Counter", {}).get("u64") == "5",
          f"counter={storage.get('Counter')}")

    raw = base64.b64decode(code["xdr"])
    check("wasm-code-entry-on-chain",
          bytes.fromhex(mf["wasm_sha256"]) in raw and len(raw) > 1000,
          f"entry_bytes={len(raw)}")

    need = 30 * 24 * 3600 // 5  # 30 days of ~5s ledgers
    for name, entry, want in (
            ("escrow5", esc, mf["ttl_evidence"]["escrow_live_until_ledger"]),
            ("instance", inst,
             mf["ttl_evidence"]["instance_live_until_ledger"]),
            ("wasm-code", code,
             mf["ttl_evidence"]["wasm_code_live_until_ledger"])):
        live_until = entry.get("liveUntilLedgerSeq") or 0
        check(f"ttl-{name}-live-until-matches-manifest",
              live_until >= want, f"live_until={live_until} manifest>={want}")
        check(f"ttl-{name}-covers-30d-from-latest",
              live_until - latest >= need,
              f"remaining_ledgers={live_until - latest} need>={need}")

# --- v3: AEAD/x402/schema escrows + latency stats -------------------------
v3 = mf["v3"]
v3ev = json.loads((ROOT / "evidence/v3.json").read_text())
check("v3-contract-matches-evidence",
      v3["contract_id"] == v3ev["contract_id"], v3["contract_id"])
check("v3-wasm-matches-evidence",
      v3["wasm_sha256"] == v3ev["wasm_sha256"], v3["wasm_sha256"][:16])
stats = v3["settlement_stats"]
check("v3-latency-samples",
      stats["n"] == len(stats["samples"]) >= 5
      and stats["min_seconds"] <= stats["median_seconds"]
      <= stats["max_seconds"],
      f"n={stats['n']} median={stats['median_seconds']}s "
      f"range={stats['min_seconds']}-{stats['max_seconds']}s")
check("v3-x402-transcript",
      v3["x402"]["transcript_steps"] == ["402-challenge", "payment-retry",
                                         "resource-delivered"])
for rel in ("README.md", "SUBMISSION-DRAFT.md", "dashboard/index.html",
            "docs/index.html"):
    text = (ROOT / rel).read_text()
    check(f"sync-{rel}-v3-contract", v3["contract_id"] in text)
    check(f"sync-{rel}-v3-median", f"{stats['median_seconds']:.2f}" in text)
for e in v3["escrows"]:
    r = rpc("getTransaction", {"hash": e["settle_tx"]})
    check(f"v3-escrow{e['id']}-tx-success",
          r.get("status") == "SUCCESS", f"ledger={r.get('ledger')}")
    flat = []
    for x in r.get("events", {}).get("contractEventsXdr", []):
        flat += x if isinstance(x, list) else [x]
    events = [xdr_decode("ContractEvent", x) for x in flat]
    mine = [ev_ for ev_ in events if ev_.get("contract_id") == v3["contract_id"]]
    topic = e["verdict"].lower()
    topics = [ev_["body"]["v0"]["topics"] for ev_ in mine]
    ok = any(t and t[0].get("symbol") == topic
             and len(t) > 1 and t[1].get("u64") == str(e["id"])
             for t in topics)
    check(f"v3-escrow{e['id']}-event-{topic}-on-v3", ok,
          f"events_on_v3={len(mine)}")

# --- payload hash, local WASM, secrets -------------------------------------
d = ev["escrows"][0]
check("payload-hash-recomputed",
      hashlib.sha256(d["payload"].encode()).hexdigest() == d["payload_hash"])
wasm = ROOT / "target/wasm32v1-none/release/payproof.wasm"
if wasm.exists():
    check("local-wasm-sha-matches-v3-deployment",
          hashlib.sha256(wasm.read_bytes()).hexdigest()
          == mf["v3"]["wasm_sha256"])
else:
    print("SKIP local-wasm-sha (not built; run `stellar contract build`)")
p = subprocess.run(["grep", "-rInE", r"S[A-Z2-7]{55}",
                    "--exclude-dir=.stellar-config", "--exclude-dir=target",
                    "--exclude-dir=.git", "."],
                   cwd=ROOT, capture_output=True, text=True)
check("no-secret-keys-in-repo", p.returncode != 0, p.stdout[:200])

print("RESULT:", "FAIL " + ",".join(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
