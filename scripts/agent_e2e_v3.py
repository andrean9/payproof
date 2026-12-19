#!/usr/bin/env python3
"""PayProof v3 evidence run on Stellar testnet.

Closes the remaining technical auditor gaps with live evidence:
  #1 x402 DELIVERED   HTTP 402 -> escrow accept -> PAYMENT-SIGNATURE
                      retry -> AEAD key reveal -> decrypt+schema ->
                      confirm (settlement sample 1)
  #2 REFUNDED         tampered sealed ciphertext: Poly1305 tag fails
                      in contract dispute
  #3 REFUNDED         schema-invalid payload (valid AEAD, honest hash,
                      missing required field): schema parser rejects
  #4..#9 DELIVERED    direct agent flow, settlement latency samples

Settlement = confirm submit -> confirmed, timed per sample; median
and range reported as measured. Testnet only, throwaway identities
in .stellar-config/ (gitignored). Writes evidence/v3.json and
evidence/agent-e2e-v3.log. Plaintext never goes on-chain.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from payproof_crypto import (aead_decrypt, aead_encrypt,
                             valid_json_price_report)
from x402_adapter import (SellerServer, b64json, check_binding,
                          commitment_hash, request_hash, unb64json)

ROOT = pathlib.Path(__file__).resolve().parent.parent
os.chdir(ROOT)
os.environ["PATH"] = (f"{pathlib.Path.home()}/.cargo/bin:"
                      f"{pathlib.Path.home()}/.cache/payproof-toolchain:"
                      + os.environ["PATH"])
os.environ["XDG_CONFIG_HOME"] = str(ROOT / ".stellar-config")
(ROOT / ".stellar-config").mkdir(exist_ok=True)
os.chmod(ROOT / ".stellar-config", 0o700)

RPC = "http://127.0.0.1:8899"
PASSPHRASE = "Test SDF Network ; September 2015"
TOKEN = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
AMOUNT = "10000000"  # 1 XLM
LOG = open(ROOT / "evidence/agent-e2e-v3.log", "w")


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


def sha(b):
    return hashlib.sha256(b).hexdigest()


def invoke(source, contract, fn, *args, send_yes=False):
    cmd = ["stellar", "contract", "invoke", "--id", contract,
           "--source-account", source, "--rpc-url", RPC,
           "--network-passphrase", PASSPHRASE]
    if send_yes:
        cmd += ["--send=yes"]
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
    return json.loads(p.stdout).get("result", {})


def main():
    bridge = subprocess.Popen([sys.executable, "scripts/rpc-bridge.py"])
    try:
        time.sleep(1)
        for who in ("buyer", "seller"):
            if run(["stellar", "keys", "address", who],
                   check=False).returncode != 0:
                run(["stellar", "keys", "generate", who,
                     "--network", "testnet"])
            addr = run(["stellar", "keys", "address", who]).stdout.strip()
            try:
                urllib.request.urlopen(
                    f"https://friendbot.stellar.org/?addr={addr}",
                    timeout=30).read()
            except Exception:
                pass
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
        log(f"contract_v3={contract} wasm_sha256={wasm_sha}")

        escrows = []
        samples = []

        def quote(plain, sealed, key, nonce, commit_plain=None,
                  request_nonce=None):
            out, _ = invoke(
                "seller", contract, "quote",
                "--buyer", buyer, "--seller", seller, "--token", TOKEN,
                "--amount", AMOUNT,
                "--payload_hash", sha(commit_plain or plain),
                "--ciphertext_hash", sha(sealed),
                "--key_hash", sha(key),
                "--schema_id", "1", "--payload_len", str(len(plain)),
                "--nonce", nonce.hex(),
                "--request_nonce", request_nonce or secrets.token_hex(16),
                "--deadline", str(int(time.time()) + 3600),
                "--challenge_secs", "600")
            return int(out)

        def delivered_flow(plain, via):
            key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
            sealed = aead_encrypt(key, nonce, plain)
            assert valid_json_price_report(plain)
            qid = quote(plain, sealed, key, nonce)
            invoke("buyer", contract, "accept", "--id", str(qid))
            invoke("seller", contract, "deliver", "--id", str(qid),
                   "--key", key.hex())
            opened = aead_decrypt(key, nonce, sealed)
            assert opened == plain and valid_json_price_report(opened)
            t0 = time.time()
            status, tx = invoke("buyer", contract, "confirm",
                                "--id", str(qid))
            settle = round(time.time() - t0, 2)
            samples.append(settle)
            escrows.append({"id": qid, "verdict": "DELIVERED",
                            "via": via, "settle_tx": tx,
                            "settle_seconds": settle,
                            "payload_hash": sha(plain)})
            log(f"escrow {qid} DELIVERED via={via} tx={tx} settle={settle}s")
            return qid

        # --- #1 x402 flow -------------------------------------------------
        plain = b'{"symbol":"XLM","price":"0.42","source":"payproof-x402"}'
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        sealed = aead_encrypt(key, nonce, plain)
        req_nonce = secrets.token_hex(16)
        qid = quote(plain, sealed, key, nonce, request_nonce=req_nonce)
        state = {}
        expires_at = int(time.time()) + 600
        commitment = commitment_hash(sha(plain), sha(sealed),
                                     sha(key), 1)
        expected = {"escrowId": qid, "buyer": buyer, "amount": AMOUNT,
                    "asset": TOKEN, "payTo": seller,
                    "contract": contract, "nonce": req_nonce,
                    "expiresAt": expires_at, "method": "GET",
                    "resource": "/data/xlm-price",
                    "commitmentHash": commitment}

        def requirements():
            return {
                "scheme": "exact", "network": "stellar:testnet",
                "amount": AMOUNT, "asset": TOKEN, "payTo": seller,
                "maxTimeoutSeconds": 600,
                "extra": {"payproof": {
                    "contract": contract, "quoteId": qid, "schemaId": 1,
                    "payloadHash": sha(plain),
                    "ciphertextHash": sha(sealed),
                    "keyHash": sha(key), "commitmentHash": commitment,
                    "nonce": nonce.hex(),
                    "requestNonce": req_nonce,
                    "expiresAt": expires_at,
                    "requestHash": request_hash(
                        "/data/xlm-price", qid, req_nonce, AMOUNT,
                        TOKEN, seller, contract, commitment),
                    "capture": "escrow verdict after AEAD delivery "
                               "verifies; refund on fraud/silence"}},
            }

        def verify_payment(payload):
            # Full binding first: escrow, buyer, amount, asset, payTo,
            # contract, nonce, request hash, expiry, accept tx shape.
            ok, reason = check_binding(payload, expected)
            if not ok:
                log(f"x402 binding rejected: {reason}")
                return False
            inner = payload["payload"]
            r = rpc("getTransaction", {"hash": inner["acceptTx"]})
            state["accept_ledger"] = r.get("ledger")
            if r.get("status") != "SUCCESS":
                return False
            # On-chain escrow record must match the issued terms and
            # still be PENDING (funds locked, not yet settled).
            out, _ = invoke("seller", contract, "get",
                            "--id", str(qid))
            esc = json.loads(out)
            terms_ok = (
                esc["buyer"] == buyer and esc["seller"] == seller
                and esc["token"] == TOKEN
                and str(esc["amount"]) == AMOUNT
                and esc["status"] == 0  # STATUS_PENDING
                and esc["request_nonce"] == req_nonce
                and int(esc["deadline"]) > int(time.time())
                and esc["payload_hash"] == sha(plain)
                and esc["ciphertext_hash"] == sha(sealed)
                and esc["key_hash"] == sha(key)
                and int(esc["schema_id"]) == 1
                and commitment_hash(esc["payload_hash"],
                                    esc["ciphertext_hash"],
                                    esc["key_hash"],
                                    int(esc["schema_id"])) == commitment)
            if not terms_ok:
                log("x402 on-chain escrow terms mismatch")
            return terms_ok

        def deliver():
            _, tx = invoke("seller", contract, "deliver",
                           "--id", str(qid), "--key", key.hex())
            state["deliver_tx"] = tx
            return tx

        server = SellerServer(requirements, verify_payment, deliver)
        url = server.start()
        try:
            try:
                urllib.request.urlopen(url, timeout=10)
                raise RuntimeError("expected HTTP 402")
            except urllib.error.HTTPError as e:
                assert e.code == 402, e.code
                challenge = unb64json(e.headers["PAYMENT-REQUIRED"])
                assert challenge["x402Version"] == 2
                assert challenge["accepts"][0]["extra"]["payproof"][
                    "quoteId"] == qid
                log(f"x402 402 challenge ok quote={qid}")
            _, accept_tx = invoke("buyer", contract, "accept",
                                  "--id", str(qid))
            sig = b64json({
                "x402Version": 2,
                "accepted": requirements(),
                "payload": {"escrowId": qid, "acceptTx": accept_tx,
                            "buyer": buyer, "amount": AMOUNT,
                            "asset": TOKEN, "payTo": seller,
                            "contract": contract, "nonce": req_nonce,
                            "commitmentHash": commitment,
                            "requestHash": request_hash(
                                "/data/xlm-price", qid, req_nonce,
                                AMOUNT, TOKEN, seller, contract,
                                commitment)},
            })
            req = urllib.request.Request(
                url, headers={"PAYMENT-SIGNATURE": sig})
            with urllib.request.urlopen(req, timeout=30) as resp:
                assert resp.status == 200
                payment_response = unb64json(resp.headers["PAYMENT-RESPONSE"])
                body = json.loads(resp.read())
            assert "key" not in body and "sealedPayload" not in body
            # Replay of the identical proof must be rejected.
            try:
                urllib.request.urlopen(req, timeout=30)
                raise RuntimeError("replay was not rejected")
            except urllib.error.HTTPError as e:
                assert e.code == 409, e.code
                log("x402 replay rejected 409, proof consumed once")
            # Buyer already holds the sealed payload from the quote
            # phase; the key is read from the on-chain escrow record.
            out, _ = invoke("buyer", contract, "get", "--id", str(qid))
            revealed = json.loads(out)["revealed_key"]
            opened = aead_decrypt(bytes.fromhex(revealed), nonce, sealed)
            assert opened == plain and valid_json_price_report(opened), opened
            log(f"x402 resource delivered, AEAD+schema ok, "
                f"payment-response tx={payment_response['transaction']}")
            t0 = time.time()
            status, tx = invoke("buyer", contract, "confirm",
                                "--id", str(qid))
            settle = round(time.time() - t0, 2)
            samples.append(settle)
            escrows.append({"id": qid, "verdict": "DELIVERED",
                            "via": "x402", "settle_tx": tx,
                            "settle_seconds": settle,
                            "payload_hash": sha(plain),
                            "accept_tx": accept_tx,
                            "deliver_tx": state["deliver_tx"]})
            log(f"escrow {qid} DELIVERED via=x402 tx={tx} settle={settle}s")
        finally:
            transcript = server.transcript
            server.stop()

        # --- #2 tampered ciphertext: AEAD tag fails in dispute ------------
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        sealed = bytearray(aead_encrypt(key, nonce, plain))
        sealed[0] ^= 1
        sealed = bytes(sealed)
        assert aead_decrypt(key, nonce, sealed) is None
        qid = quote(plain, sealed, key, nonce)
        invoke("buyer", contract, "accept", "--id", str(qid))
        invoke("seller", contract, "deliver", "--id", str(qid),
               "--key", key.hex())
        status, tx = invoke("buyer", contract, "dispute",
                            "--id", str(qid), "--ciphertext", sealed.hex())
        assert int(status) == 2
        escrows.append({"id": qid, "verdict": "REFUNDED",
                        "via": "aead-tamper-dispute", "settle_tx": tx,
                        "payload_hash": sha(plain)})
        log(f"escrow {qid} REFUNDED via=aead-tamper-dispute tx={tx}")

        # --- #3 schema-invalid payload: parser rejects in dispute ---------
        bad = b'{"symbol":"XLM","price":"0.42"}'
        assert not valid_json_price_report(bad)
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        sealed = aead_encrypt(key, nonce, bad)
        qid = quote(bad, sealed, key, nonce)
        invoke("buyer", contract, "accept", "--id", str(qid))
        invoke("seller", contract, "deliver", "--id", str(qid),
               "--key", key.hex())
        status, tx = invoke("buyer", contract, "dispute",
                            "--id", str(qid), "--ciphertext", sealed.hex())
        assert int(status) == 2
        escrows.append({"id": qid, "verdict": "REFUNDED",
                        "via": "schema-invalid-dispute", "settle_tx": tx,
                        "payload_hash": sha(bad)})
        log(f"escrow {qid} REFUNDED via=schema-invalid-dispute tx={tx}")

        # --- #4..#9 latency samples ---------------------------------------
        for i in range(6):
            p = (f'{{"symbol":"XLM","price":"0.4{i}",'
                 f'"source":"payproof-latency"}}').encode()
            delivered_flow(p, "agent-latency-sample")

        stats = {
            "samples": samples, "n": len(samples),
            "median_seconds": round(statistics.median(samples), 2),
            "min_seconds": min(samples), "max_seconds": max(samples),
            "method": "confirm submit -> confirmed via Stellar CLI, "
                      "per sample, testnet",
        }
        ev = {
            "network": "testnet", "contract_id": contract,
            "wasm_sha256": wasm_sha, "buyer": buyer, "seller": seller,
            "cipher": "ChaCha20-Poly1305 AEAD (RFC 8439), AAD payproof-v3",
            "schema": "schema 1 full JSON parse + required symbol/price/"
                      "source sanity, enforced in contract dispute",
            "x402": {"transcript_steps": [t["step"] for t in transcript],
                     "scheme": "exact + payproof escrow extension",
                     "network": "stellar:testnet",
                     "facilitator": "none; self-verified on-chain, "
                                    "not Coinbase facilitator compatible"},
            "escrows": escrows, "settlement_stats": stats,
            "honest_limits": [
                "no external users yet",
                "no head-to-head benchmark vs OrbitGuard/Tollbooth",
                "hash+schema do not prove data truth",
            ],
        }
        (ROOT / "evidence/v3.json").write_text(
            json.dumps(ev, indent=2) + "\n")
        log(json.dumps(stats, indent=2))
        log(f"v3 done contract={contract} escrows={len(escrows)}")
    finally:
        bridge.terminate()


if __name__ == "__main__":
    main()
