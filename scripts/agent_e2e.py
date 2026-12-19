#!/usr/bin/env python3
"""PayProof agent end-to-end demo on Stellar testnet.

Two agents, one escrow contract, five escrows:
  #1 DELIVERED  buyer-agent confirms after off-chain decrypt
  #2 REFUNDED   seller-agent reveals the wrong key
  #3 EXPIRED    seller-agent stays silent past the deadline
  #4 REFUNDED   dispute: contract decrypts and catches fraud payload
  #5 PENDING    30-day deadline, bump() TTL evidence (long-lived)

Privacy: plaintext never goes on-chain. Seller encrypts off-chain
(XOR keystream, block i = SHA-256(key || i_be32)), buyer holds only
ciphertext until the key is revealed on-chain. Dispute (#4) is the
only path that publishes ciphertext, by the buyer's choice.

Testnet only. Fresh throwaway identities in .stellar-config/
(gitignored). Writes evidence/testnet.json + evidence/agent-e2e.log.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
os.chdir(ROOT)
os.environ["PATH"] = f"{pathlib.Path.home()}/.cargo/bin:{pathlib.Path.home()}/.cache/payproof-toolchain:" + os.environ["PATH"]
os.environ["XDG_CONFIG_HOME"] = str(ROOT / ".stellar-config")
(ROOT / ".stellar-config").mkdir(exist_ok=True)
os.chmod(ROOT / ".stellar-config", 0o700)
(ROOT / "evidence").mkdir(exist_ok=True)

RPC = "http://127.0.0.1:8899"
PASSPHRASE = "Test SDF Network ; September 2015"
TOKEN = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"  # native XLM SAC, testnet
AMOUNT = "10000000"  # 1 XLM
LOG = open(ROOT / "evidence/agent-e2e.log", "w")


def log(msg):
    print(msg)
    LOG.write(msg + "\n")
    LOG.flush()


def run(cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    LOG.write(f"$ {' '.join(cmd)}\n{p.stdout}{p.stderr}\n")
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stderr[-2000:]}")
    return p


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def encrypt(key: bytes, plain: bytes) -> bytes:
    out = bytearray()
    for block in range((len(plain) + 31) // 32):
        stream = hashlib.sha256(key + block.to_bytes(4, "big")).digest()
        chunk = plain[block * 32:(block + 1) * 32]
        out.extend(c ^ s for c, s in zip(chunk, stream))
    return bytes(out)


def invoke(source, contract, fn, *args, signers=(), send_yes=False):
    cmd = ["stellar", "contract", "invoke", "--id", contract,
           "--source-account", source, "--rpc-url", RPC,
           "--network-passphrase", PASSPHRASE]
    if send_yes:
        cmd += ["--send=yes"]
    for signer in signers:
        cmd += ["--sign-with-key", signer]
    p = run(cmd + ["--", fn, *args])
    tx = re.findall(r"[0-9a-f]{64}", p.stderr)
    return p.stdout.strip().strip('"'), (tx[-1] if tx else "")


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params}).encode()
    p = subprocess.run(["curl", "-s", "-m", "60", "-X", "POST",
                        "https://soroban-testnet.stellar.org",
                        "-H", "Content-Type: application/json",
                        "--data-binary", "@-"],
                       input=body, capture_output=True)
    return json.loads(p.stdout)


def ledger_entry_ttl(contract, escrow_id):
    """liveUntilLedgerSeq for the escrow record + instance, via RPC."""
    def key_xdr(key_json):
        p = run(["stellar", "xdr", "encode", "--type", "LedgerKey", key_json],
                check=False)
        return p.stdout.strip()
    keys = []
    for key in (
        {"vec": [{"symbol": "Escrow"}, {"u64": str(escrow_id)}]},
        {"ledger_key_contract_instance": None},
    ):
        x = key_xdr(json.dumps({"contract_data": {
            "contract": contract, "key": key, "durability": "persistent"}}))
        if x:
            keys.append(x)
    if not keys:
        return {}
    res = rpc("getLedgerEntries", {"keys": keys}).get("result", {})
    out = {"latest_ledger": res.get("latestLedger")}
    entries = res.get("entries", [])
    if len(entries) >= 1:
        out["escrow_live_until"] = entries[0].get("liveUntilLedgerSeq")
    if len(entries) >= 2:
        out["instance_live_until"] = entries[1].get("liveUntilLedgerSeq")
    return out


def main():
    bridge = subprocess.Popen([sys.executable, "scripts/rpc-bridge.py"])
    try:
        time.sleep(1)
        for who in ("buyer", "seller"):
            if run(["stellar", "keys", "address", who], check=False).returncode != 0:
                run(["stellar", "keys", "generate", who, "--network", "testnet"])
            addr = run(["stellar", "keys", "address", who]).stdout.strip()
            try:
                urllib.request.urlopen(
                    f"https://friendbot.stellar.org/?addr={addr}", timeout=30).read()
            except Exception:
                pass  # already funded
        buyer = run(["stellar", "keys", "address", "buyer"]).stdout.strip()
        seller = run(["stellar", "keys", "address", "seller"]).stdout.strip()
        log(f"buyer-agent={buyer}\nseller-agent={seller}")

        run(["stellar", "contract", "build"])
        wasm = ROOT / "target/wasm32v1-none/release/payproof.wasm"
        wasm_sha = sha(wasm.read_bytes())
        p = run(["stellar", "contract", "deploy", "--wasm", str(wasm),
                 "--source-account", "buyer", "--rpc-url", RPC,
                 "--network-passphrase", PASSPHRASE])
        contract = p.stdout.strip().splitlines()[-1].strip()
        log(f"contract={contract} wasm_sha256={wasm_sha}")

        payload = b'{"symbol":"XLM","price":"0.42","source":"payproof-demo"}'
        key = bytes([7]) * 32
        escrows = []

        def create(plain, enc_key, deadline, challenge, commit_plain=None):
            ct = encrypt(enc_key, plain)
            out, tx = invoke(
                "seller", contract, "quote",
                "--buyer", buyer, "--seller", seller, "--token", TOKEN,
                "--amount", AMOUNT,
                "--payload_hash", sha(commit_plain or plain),
                "--ciphertext_hash", sha(ct),
                "--key_hash", sha(enc_key),
                "--schema_id", "1", "--payload_len", str(len(plain)),
                "--deadline", str(deadline), "--challenge_secs", str(challenge))
            qid = int(out)
            log(f"seller-agent quoted escrow {qid}; buyer-agent accepting")
            invoke("buyer", contract, "accept", "--id", str(qid))
            return qid, ct, tx

        now = int(time.time())
        # #1 DELIVERED via buyer confirm after off-chain decrypt
        id1, ct1, _ = create(payload, key, now + 3600, 600)
        _, tx_deliver = invoke("seller", contract, "deliver",
                               "--id", str(id1), "--key", key.hex())
        plain = encrypt(key, ct1)
        assert plain == payload and sha(plain) == sha(payload)
        log(f"escrow {id1}: buyer-agent decrypted off-chain, hash matches, confirming")
        t0 = time.time()
        status, tx1 = invoke("buyer", contract, "confirm", "--id", str(id1))
        settle = round(time.time() - t0, 1)
        escrows.append({"id": id1, "status": int(status), "verdict": "DELIVERED",
                        "payload_hash": sha(payload), "settle_tx": tx1,
                        "payload": payload.decode(), "amount": "1 XLM"})
        log(f"escrow {id1} DELIVERED tx={tx1} settle={settle}s")

        # #2 REFUNDED wrong key
        id2, _, _ = create(payload, key, now + 3600, 600)
        status, tx2 = invoke("seller", contract, "deliver",
                             "--id", str(id2), "--key", (bytes([9]) * 32).hex())
        escrows.append({"id": id2, "status": int(status), "verdict": "REFUNDED",
                        "payload_hash": sha(payload), "settle_tx": tx2,
                        "amount": "1 XLM"})
        log(f"escrow {id2} REFUNDED (wrong key) tx={tx2}")

        # #3 EXPIRED silence
        id3, _, _ = create(payload, key, int(time.time()) + 20, 600)
        log(f"escrow {id3}: waiting for deadline")
        time.sleep(30)
        status, tx3 = invoke("buyer", contract, "expire", "--id", str(id3))
        escrows.append({"id": id3, "status": int(status), "verdict": "EXPIRED",
                        "payload_hash": sha(payload), "settle_tx": tx3,
                        "amount": "1 XLM"})
        log(f"escrow {id3} EXPIRED tx={tx3}")

        # #4 REFUNDED dispute fraud: committed payload != encrypted payload
        garbage = b'{"symbol":"XLM","price":"9999","source":"fake-data-123"}'
        assert len(garbage) == len(payload)
        id4, ct4, _ = create(garbage, key, now + 3600, 600, commit_plain=payload)
        invoke("seller", contract, "deliver", "--id", str(id4), "--key", key.hex())
        status, tx4 = invoke("buyer", contract, "dispute",
                             "--id", str(id4), "--ciphertext", ct4.hex())
        escrows.append({"id": id4, "status": int(status), "verdict": "REFUNDED",
                        "payload_hash": sha(payload), "settle_tx": tx4,
                        "amount": "1 XLM", "via": "dispute-fraud"})
        log(f"escrow {id4} REFUNDED (dispute, contract caught fraud) tx={tx4}")

        # #5 long-lived 30-day escrow + permissionless bump TTL evidence
        id5, _, tx5create = create(payload, key, now + 30 * 24 * 3600, 3600)
        ttl_before = ledger_entry_ttl(contract, id5)
        extend_to, tx5bump = invoke("buyer", contract, "bump", "--id", str(id5), send_yes=True)
        ttl_after = ledger_entry_ttl(contract, id5)
        escrows.append({"id": id5, "status": 0, "verdict": "PENDING",
                        "payload_hash": sha(payload), "settle_tx": tx5bump,
                        "amount": "1 XLM", "via": "bump-ttl",
                        "deadline_days": 30})
        log(f"escrow {id5} PENDING 30d bump extend_to={extend_to} tx={tx5bump}")
        log(f"ttl before={ttl_before} after={ttl_after}")

        ev = {
            "network": "testnet", "contract_id": contract, "token": TOKEN,
            "buyer": buyer, "seller": seller, "settle_seconds": settle,
            "wasm_sha256": wasm_sha, "escrows": escrows,
            "ttl_evidence": {"escrow_id": id5, "extend_to_ledgers": int(extend_to),
                             "before": ttl_before, "after": ttl_after,
                             "bump_tx": tx5bump, "create_tx": tx5create},
        }
        (ROOT / "evidence/testnet.json").write_text(json.dumps(ev, indent=2) + "\n")
        log(json.dumps(ev, indent=2))
    finally:
        bridge.terminate()


if __name__ == "__main__":
    main()
