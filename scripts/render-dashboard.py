#!/usr/bin/env python3
"""Fill dashboard/index.html placeholders from evidence/testnet.json.

Every number on the page comes from measured on-chain evidence; this
script refuses to render if a verdict is missing.
"""
import json
import pathlib

root = pathlib.Path(__file__).resolve().parent.parent
ev = json.loads((root / "evidence/testnet.json").read_text())
html = (root / "dashboard/template.html").read_text()

by_status = {e["status"]: e for e in ev["escrows"]}
assert {1, 2, 3} <= set(by_status), f"missing verdicts: {sorted(by_status)}"
total = len(ev["escrows"])
counts = {s: sum(1 for e in ev["escrows"] if e["status"] == s) for s in range(4)}
assert total == sum(counts.values()), "accounting does not reconcile"

d, r, x = by_status[1], by_status[2], by_status[3]
repl = {
    "__CONTRACT_ID__": ev["contract_id"],
    "__SETTLE_SECONDS__": f"{ev['settle_seconds']:.1f}",
    "__TOTAL_ESCROWS__": str(total),
    "__N_DELIVERED__": str(counts[1]),
    "__N_REFUNDED__": str(counts[2]),
    "__N_EXPIRED__": str(counts[3]),
    "__N_PENDING__": str(counts[0]),
    "__ID_DELIVERED__": str(d["id"]), "__TX_DELIVERED__": d["settle_tx"],
    "__TX_DELIVERED_SHORT__": d["settle_tx"][:12] + "…",
    "__ID_REFUNDED__": str(r["id"]), "__TX_REFUNDED__": r["settle_tx"],
    "__TX_REFUNDED_SHORT__": r["settle_tx"][:12] + "…",
    "__ID_EXPIRED__": str(x["id"]), "__TX_EXPIRED__": x["settle_tx"],
    "__TX_EXPIRED_SHORT__": x["settle_tx"][:12] + "…",
    "__SAMPLE_PAYLOAD__": d["payload"],
    "__SAMPLE_PAYLOAD_JS__": d["payload"].replace('"', '\\"'),
    "__SAMPLE_HASH__": d["payload_hash"],
    "__LEDGER_JSON__": json.dumps(ev["escrows"]),
}
for k, v in repl.items():
    assert k in html, f"placeholder {k} not in template"
    html = html.replace(k, v)
assert "__" not in html.replace("__", "", 0) or "__" not in html, "unfilled placeholder"
out = root / "dashboard" / "index.html"
out.write_text(html)
print(f"rendered {out} contract={ev['contract_id']}")
