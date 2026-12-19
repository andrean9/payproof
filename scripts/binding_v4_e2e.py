#!/usr/bin/env python3
"""PayProof binding v4 evidence run on Stellar testnet.

Deploys the current contract (v4: requestNonce bound on-chain in
quote) as a SEPARATE binding proof; the v3 evidence/accounting
(10 escrows) is untouched and stays the primary identity.

Proves live, in one x402 flow:
  1. requestNonce in the escrow record on-chain, exact match.
  2. acceptTx proven to be the accept(escrow) call itself by
     decoding the transaction envelope (a different SUCCESS tx,
     the quote tx, is rejected by the same check).
  3. Persistent spent-set with TTL: replay 409, server restart,
     replay still 409.
  4. payment-identifier: same id + same fingerprint -> cached 200
     (deliver once), same id + different fingerprint -> 409,
     cached response survives the restart too.
Then buyer decrypts, validates schema, confirms DELIVERED.
Writes evidence/binding-v4.json + evidence/binding-v4.log.
Testnet only, throwaway identities in .stellar-config/ (gitignored).
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from payproof_crypto import (aead_decrypt, aead_encrypt,
                             valid_json_price_report)
from x402_adapter import (SellerServer, accept_tx_matches, b64json,
                          check_binding, commitment_hash, request_hash,
                          unb64json)

ROOT = pathlib.Path(__file__).resolve().parent.parent
os.chdir(ROOT)
os.environ["PATH"] = (f"{pathlib.Path.home()}/.cargo/bin:"
                      f"{pathlib.Path.home()}/.cache/payproof-toolchain:"
                      + os.environ["PATH"])
os.environ["XDG_CONFIG_HOME"] = str(ROOT / ".stellar-config")
RPC = "http://127.0.0.1:8899"
PASSPHRASE = "Test SDF Network ; September 2015"
TOKEN = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
AMOUNT = "10000000"
STORE = ROOT / ".payproof-spent-v4.json"
LOG = open(ROOT / "evidence/binding-v4.log", "w")


def log(msg):
    print(msg)
    LOG.write(msg + "\n")
    LOG.flush()


def run(cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    LOG.write(f"$ {' '.join(cmd)}\n{p.stdout}{p.stderr}\n")
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n"
                           f"{p.stderr[-2000:]}")
    return p


def sha(b):
    return hashlib.sha256(b).hexdigest()


def invoke(source, contract, fn, *args):
    p = run(["stellar", "contract", "invoke", "--id", contract,
             "--source-account", source, "--rpc-url", RPC,
             "--network-passphrase", PASSPHRASE, "--", fn, *args])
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


def decode_envelope(tx_hash):
    r = rpc("getTransaction", {"hash": tx_hash})
    if r.get("status") != "SUCCESS":
        return None, r
    p = run(["stellar", "xdr", "decode", "--type",
             "TransactionEnvelope", r["envelopeXdr"]])
    return json.loads(p.stdout), r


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
        log(f"contract_v4={contract} wasm_sha256={wasm_sha}")

        plain = b'{"symbol":"XLM","price":"0.42","source":"payproof-binding-v4"}'
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        sealed = aead_encrypt(key, nonce, plain)
        req_nonce = secrets.token_hex(16)
        out, quote_tx = invoke(
            "seller", contract, "quote",
            "--buyer", buyer, "--seller", seller, "--token", TOKEN,
            "--amount", AMOUNT, "--payload_hash", sha(plain),
            "--ciphertext_hash", sha(sealed), "--key_hash", sha(key),
            "--schema_id", "1", "--payload_len", str(len(plain)),
            "--nonce", nonce.hex(), "--request_nonce", req_nonce,
            "--deadline", str(int(time.time()) + 3600),
            "--challenge_secs", "600")
        qid = int(out)
        log(f"escrow {qid} quoted request_nonce={req_nonce} "
            f"quote_tx={quote_tx}")

        # 1. requestNonce on-chain, exact.
        esc = json.loads(invoke("seller", contract, "get",
                                "--id", str(qid))[0])
        assert esc["request_nonce"] == req_nonce, esc
        log("request_nonce on-chain exact match PASS")

        expires_at = int(time.time()) + 600
        commitment = commitment_hash(sha(plain), sha(sealed),
                                     sha(key), 1)
        expected = {"escrowId": qid, "buyer": buyer, "amount": AMOUNT,
                    "asset": TOKEN, "payTo": seller,
                    "contract": contract, "nonce": req_nonce,
                    "expiresAt": expires_at, "method": "GET",
                    "resource": "/data/xlm-price",
                    "commitmentHash": commitment}
        state = {"deliveries": 0}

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
                    "nonce": nonce.hex(), "requestNonce": req_nonce,
                    "expiresAt": expires_at,
                    "requestHash": request_hash(
                        "/data/xlm-price", qid, req_nonce, AMOUNT,
                        TOKEN, seller, contract, commitment),
                    "capture": "escrow verdict after AEAD delivery "
                               "verifies; refund on fraud/silence"}},
            }

        def verify_payment(payload):
            ok, reason = check_binding(payload, expected)
            if not ok:
                log(f"binding rejected: {reason}")
                return False
            inner = payload["payload"]
            # 2. acceptTx must BE the accept(escrow) call.
            envelope, r = decode_envelope(inner["acceptTx"])
            if envelope is None or not accept_tx_matches(
                    envelope, contract, qid, buyer):
                log("acceptTx is not the accept call for this escrow")
                return False
            state["accept_ledger"] = r.get("ledger")
            esc = json.loads(invoke("seller", contract, "get",
                                    "--id", str(qid))[0])
            return (
                esc["buyer"] == buyer and esc["seller"] == seller
                and esc["token"] == TOKEN
                and str(esc["amount"]) == AMOUNT
                and esc["status"] == 0  # STATUS_PENDING, funds locked
                and int(esc["deadline"]) > int(time.time())
                and esc["request_nonce"] == req_nonce
                and esc["payload_hash"] == sha(plain)
                and esc["ciphertext_hash"] == sha(sealed)
                and esc["key_hash"] == sha(key)
                and int(esc["schema_id"]) == 1
                and commitment_hash(esc["payload_hash"],
                                    esc["ciphertext_hash"],
                                    esc["key_hash"],
                                    int(esc["schema_id"])) == commitment)

        def deliver():
            state["deliveries"] += 1
            _, tx = invoke("seller", contract, "deliver",
                           "--id", str(qid), "--key", key.hex())
            state["deliver_tx"] = tx
            return tx

        def get(url, sig=None, headers=None):
            h = dict(headers or {})
            if sig:
                h["PAYMENT-SIGNATURE"] = sig
            req = urllib.request.Request(url, headers=h)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, json.loads(resp.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}")

        if STORE.exists():
            STORE.unlink()
        pid = {"PAYMENT-IDENTIFIER": "payproof-v4-" + secrets.token_hex(8)}
        proof = None
        checks = {}
        for round_no in (1, 2):  # round 2 = after server restart
            server = SellerServer(requirements, verify_payment, deliver,
                                  spent_store_path=str(STORE),
                                  spent_ttl_seconds=3600)
            url = server.start()
            try:
                if round_no == 1:
                    code, _ = get(url)
                    assert code == 402, code
                    _, accept_tx = invoke("buyer", contract, "accept",
                                          "--id", str(qid))
                    state["accept_tx"] = accept_tx
                    # A different SUCCESS tx (the quote) must not pass
                    # as the accept proof.
                    env_q, _ = decode_envelope(quote_tx)
                    checks["quote_tx_rejected_as_accept"] = (
                        not accept_tx_matches(env_q, contract, qid,
                                              buyer))
                    assert checks["quote_tx_rejected_as_accept"]
                    log("quote tx rejected as accept proof PASS")
                    proof = b64json({
                        "x402Version": 2, "accepted": requirements(),
                        "payload": {
                            "escrowId": qid, "acceptTx": accept_tx,
                            "buyer": buyer, "amount": AMOUNT,
                            "asset": TOKEN, "payTo": seller,
                            "contract": contract, "nonce": req_nonce,
                            "commitmentHash": commitment,
                            "requestHash": request_hash(
                                "/data/xlm-price", qid, req_nonce,
                                AMOUNT, TOKEN, seller, contract,
                                commitment)}})
                    code, body = get(url, proof, pid)
                    assert code == 200, (code, body)
                    assert "key" not in body
                    checks["delivered_once"] = state["deliveries"] == 1
                    log(f"x402 delivered deliver_tx={body['deliverTx']}")
                    # 4a. same id + same fingerprint -> cached 200.
                    code2, body2 = get(url, proof, pid)
                    checks["payment_id_cached"] = (
                        code2 == 200 and body2 == body
                        and state["deliveries"] == 1)
                    assert checks["payment_id_cached"]
                    log("payment-identifier cached response PASS")
                    # 4b. same id + different fingerprint -> 409.
                    other = json.loads(json.dumps(unb64json(proof)))
                    other["payload"]["acceptTx"] = "bb" * 32
                    code3, _ = get(url, b64json(other), pid)
                    checks["payment_id_conflict_409"] = code3 == 409
                    assert checks["payment_id_conflict_409"]
                    log("payment-identifier fingerprint conflict 409 PASS")
                    # 3a. replay without payment id -> 409.
                    code4, _ = get(url, proof)
                    checks["replay_409"] = code4 == 409
                    assert checks["replay_409"]
                    log("replay rejected 409 PASS")
                else:
                    # 3b. restart: spent-set persisted on disk.
                    code, _ = get(url, proof)
                    checks["replay_409_after_restart"] = code == 409
                    assert checks["replay_409_after_restart"]
                    log("replay still 409 after server restart PASS")
                    code2, body2 = get(url, proof, pid)
                    checks["payment_id_cached_after_restart"] = (
                        code2 == 200
                        and body2["deliverTx"] == state["deliver_tx"]
                        and state["deliveries"] == 1)
                    assert checks["payment_id_cached_after_restart"]
                    log("payment-identifier cache survives restart PASS")
            finally:
                server.stop()

        esc = json.loads(invoke("buyer", contract, "get",
                                "--id", str(qid))[0])
        opened = aead_decrypt(bytes.fromhex(esc["revealed_key"]),
                              nonce, sealed)
        assert opened == plain and valid_json_price_report(opened)
        status, settle_tx = invoke("buyer", contract, "confirm",
                                   "--id", str(qid))
        assert int(status) == 1  # STATUS_DELIVERED
        r = rpc("getTransaction", {"hash": settle_tx})
        log(f"escrow {qid} DELIVERED settle_tx={settle_tx} "
            f"ledger={r.get('ledger')}")

        ev = {
            "network": "testnet", "version": "v4-binding-proof",
            "label": "separate binding proof; v3 10-escrow accounting "
                     "unchanged and remains primary",
            "contract_id": contract, "wasm_sha256": wasm_sha,
            "buyer": buyer, "seller": seller,
            "escrow_id": qid, "request_nonce": req_nonce,
            "quote_tx": quote_tx, "accept_tx": state["accept_tx"],
            "accept_ledger": state.get("accept_ledger"),
            "deliver_tx": state["deliver_tx"],
            "settle_tx": settle_tx, "ledger": r.get("ledger"),
            "verdict": "DELIVERED", "event_topic": "delivered",
            "checks": checks,
            "spent_set": "persistent JSON store with TTL, atomic "
                         "rename; replay 409 before and after restart",
            "payment_identifier": "same id + same fingerprint cached; "
                                  "same id + different fingerprint 409",
            "accept_tx_proof": "envelope decoded; exactly one "
                               "invoke_contract accept(escrow) call "
                               "sourced by buyer; quote tx rejected",
        }
        (ROOT / "evidence/binding-v4.json").write_text(
            json.dumps(ev, indent=2) + "\n")
        log(json.dumps(checks, indent=2))
        log(f"binding v4 done contract={contract}")
    finally:
        bridge.terminate()


if __name__ == "__main__":
    main()
