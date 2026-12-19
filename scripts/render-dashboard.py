#!/usr/bin/env python3
"""Fill dashboard + docs Pages placeholders from evidence/manifest.json (v2).

Manifest is the source of truth for contract, accounting, settlement
time and tx list; evidence/testnet.json supplies payload/hash detail
and must agree with the manifest or rendering refuses.

Every number on the page comes from measured on-chain evidence; this
script refuses to render if a verdict is missing.
"""
import json
import pathlib

root = pathlib.Path(__file__).resolve().parent.parent
ev = json.loads((root / "evidence/testnet.json").read_text())
mf = json.loads((root / "evidence/manifest.json").read_text())
assert mf["contract_id"] == ev["contract_id"], "manifest/evidence contract mismatch"
assert mf["settle_seconds_measured"] == ev["settle_seconds"], "settle seconds mismatch"
assert [m["tx"] for m in mf["escrows"]] == [e["settle_tx"] for e in ev["escrows"]], "tx list mismatch"
html = (root / "dashboard/template.html").read_text()

by_status = {e["status"]: e for e in ev["escrows"]}
assert {1, 2, 3} <= set(by_status), f"missing verdicts: {sorted(by_status)}"
total = mf["escrows_total"]
assert total == len(ev["escrows"]) == len(mf["escrows"])
counts = {s: sum(1 for e in ev["escrows"] if e["status"] == s) for s in range(4)}
assert total == sum(counts.values()), "accounting does not reconcile"

d, r, x = by_status[1], by_status[2], by_status[3]
v3 = mf["v3"]
stats = v3["settlement_stats"]
assert stats["n"] == len(stats["samples"]) >= 5
v3_rows = "".join(
    f'<tr><td>{e["id"]}</td><td>{e["verdict"]}</td><td>{e["via"]}</td>'
    f'<td class="mono"><a href="https://stellar.expert/explorer/testnet/tx/{e["settle_tx"]}">{e["settle_tx"][:12]}…</a></td></tr>'
    for e in v3["escrows"])
repl = {
    "__CONTRACT_ID__": mf["contract_id"],
    "__SETTLE_SECONDS__": f"{mf['settle_seconds_measured']:.1f}",
    "__TOTAL_ESCROWS__": str(total),
    "__N_DELIVERED__": str(counts[1]),
    "__N_REFUNDED__": str(counts[2]),
    "__N_EXPIRED__": str(counts[3]),
    "__N_PENDING__": str(mf["pending"]),
    "__N_SETTLEMENTS__": str(mf["settlements"]),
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
    "__V3_CONTRACT__": v3["contract_id"],
    "__V3_N__": str(stats["n"]),
    "__V3_MEDIAN__": f"{stats['median_seconds']:.2f}",
    "__V3_MIN__": f"{stats['min_seconds']:.2f}",
    "__V3_MAX__": f"{stats['max_seconds']:.2f}",
    "__V3_ROWS__": v3_rows,
}
for k, v in repl.items():
    assert k in html, f"placeholder {k} not in template"
    html = html.replace(k, v)
assert "__" not in html.replace("__", "", 0) or "__" not in html, "unfilled placeholder"
assert counts[0] == mf["pending"] and total - counts[0] == mf["settlements"]
for rel in ("dashboard/index.html", "docs/index.html"):
    out = root / rel
    out.write_text(html)
    print(f"rendered {out} contract={mf['contract_id']} escrows={total} settlements={mf['settlements']} pending={mf['pending']} settle={mf['settle_seconds_measured']}s")
