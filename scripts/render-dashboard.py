#!/usr/bin/env python3
"""Render dashboard + docs Pages from evidence/manifest.json.

Manifest primary identity is v3 (contract, 10 escrows, median latency);
history_v2 is rendered only in clearly labelled history sections.
Refuses to render if manifest and evidence files disagree.
"""
import json
import pathlib
import statistics

root = pathlib.Path(__file__).resolve().parent.parent
mf = json.loads((root / "evidence/manifest.json").read_text())
v3ev = json.loads((root / "evidence/v3.json").read_text())
hist_ev = json.loads((root / "evidence/testnet.json").read_text())
v4ev = json.loads((root / "evidence/binding-v4.json").read_text())
hist = mf["history_v2"]

assert mf["version"] == "v3"
assert mf["contract_id"] == v3ev["contract_id"], "v3 contract mismatch"
assert mf["wasm_sha256"] == v3ev["wasm_sha256"], "v3 wasm mismatch"
assert [e["settle_tx"] for e in mf["escrows"]] == \
    [e["settle_tx"] for e in v3ev["escrows"]], "v3 tx list mismatch"
assert hist["contract_id"] == hist_ev["contract_id"], "history contract mismatch"
assert mf["binding_v4"]["contract_id"] == v4ev["contract_id"], "v4 contract mismatch"
assert mf["binding_v4"]["settle_tx"] == v4ev["settle_tx"], "v4 tx mismatch"
assert all(v4ev["checks"].values()), "v4 checks not all true"
assert [e["tx"] for e in hist["escrows"]] == \
    [e["settle_tx"] for e in hist_ev["escrows"]], "history tx mismatch"

esc = mf["escrows"]
counts = {v: sum(1 for e in esc if e["verdict"] == v)
          for v in ("DELIVERED", "REFUNDED", "EXPIRED", "PENDING")}
assert mf["escrows_total"] == len(esc) == 10
assert mf["settlements"] == 10 - counts["PENDING"] == 10
assert mf["pending"] == counts["PENDING"] == 0
stats = mf["settlement_stats"]
assert stats["n"] == len(stats["samples"]) >= 5
assert abs(statistics.median(stats["samples"]) - stats["median_seconds"]) < 1e-9
assert mf["median_seconds"] == stats["median_seconds"] == 9.63

delivered = next(e for e in esc if e["id"] == 1)
refunded = next(e for e in esc if e["id"] == 2)
hist_expired = next(e for e in esc if e["verdict"] == "EXPIRED")
sample = hist_ev["escrows"][0]

v3_rows = "".join(
    f'<tr><td>{e["id"]}</td><td>{e["verdict"]}</td><td>{e["via"]}</td>'
    f'<td class="mono"><a href="https://stellar.expert/explorer/testnet/tx/'
    f'{e["settle_tx"]}">{e["settle_tx"][:12]}…</a></td></tr>'
    for e in esc)

html = (root / "dashboard/template.html").read_text()
repl = {
    "__CONTRACT_ID__": mf["contract_id"],
    "__WASM_SHA256__": mf["wasm_sha256"],
    "__HISTORY_CONTRACT__": hist["contract_id"],
    "__SETTLE_SECONDS__": f"{stats['median_seconds']:.2f}",
    "__TOTAL_ESCROWS__": str(mf["escrows_total"]),
    "__N_DELIVERED__": str(counts["DELIVERED"]),
    "__N_REFUNDED__": str(counts["REFUNDED"]),
    "__N_EXPIRED__": str(counts["EXPIRED"]),
    "__N_PENDING__": str(counts["PENDING"]),
    "__N_SETTLEMENTS__": str(mf["settlements"]),
    "__ID_DELIVERED__": str(delivered["id"]),
    "__TX_DELIVERED__": delivered["settle_tx"],
    "__TX_DELIVERED_SHORT__": delivered["settle_tx"][:12] + "…",
    "__ID_REFUNDED__": str(refunded["id"]),
    "__TX_REFUNDED__": refunded["settle_tx"],
    "__TX_REFUNDED_SHORT__": refunded["settle_tx"][:12] + "…",
    "__ID_EXPIRED__": str(hist_expired["id"]),
    "__TX_EXPIRED__": hist_expired["settle_tx"],
    "__TX_EXPIRED_SHORT__": hist_expired["settle_tx"][:12] + "…",
    "__SAMPLE_PAYLOAD__": sample["payload"],
    "__SAMPLE_PAYLOAD_JS__": sample["payload"].replace('"', '\\"'),
    "__SAMPLE_HASH__": sample["payload_hash"],
    "__LEDGER_JSON__": json.dumps(hist_ev["escrows"]),
    "__V3_N__": str(stats["n"]),
    "__V3_MEDIAN__": f"{stats['median_seconds']:.2f}",
    "__V3_MIN__": f"{stats['min_seconds']:.2f}",
    "__V3_MAX__": f"{stats['max_seconds']:.2f}",
    "__V3_ROWS__": v3_rows,
    "__V4_CONTRACT__": v4ev["contract_id"],
    "__V4_ID__": str(v4ev["escrow_id"]),
    "__V4_TX__": v4ev["settle_tx"],
    "__V4_TX_SHORT__": v4ev["settle_tx"][:12] + "…",
    "__V4_NONCE__": v4ev["request_nonce"],
}
for k, v in repl.items():
    assert k in html, f"placeholder {k} not in template"
    html = html.replace(k, v)
assert "__" not in html, "unfilled placeholder"
hero = html.split("</header>")[0]
assert mf["contract_id"] in hero and "9.63" in hero
assert hist["contract_id"] not in hero and "12.4" not in hero
for rel in ("dashboard/index.html", "docs/index.html"):
    (root / rel).write_text(html)
    print(f"rendered {rel} contract={mf['contract_id']} escrows=10 "
          f"settlements=10 pending=0 median=9.63s")
