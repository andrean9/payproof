#!/usr/bin/env python3
"""x402 adaptor for PayProof (HTTP 402, x402 v2 header names).

Flow: buyer GETs the resource -> 402 + PAYMENT-REQUIRED (base64 JSON:
scheme "exact", network "stellar:testnet", amount, asset, payTo, and
a PayProof escrow extension carrying the signed quote terms, a
one-time request nonce, and its expiry) -> buyer locks the escrow
on-chain (accept) and retries with PAYMENT-SIGNATURE (base64 JSON
naming the escrow, accept tx, buyer, amount, asset, payTo, contract,
request hash, and nonce) -> server verifies the full binding against
the on-chain escrow record (status PENDING, exact buyer/seller/token/
amount/hashes/deadline) plus the accept tx, consumes the
(escrowId, acceptTx, nonce) triple exactly once, reveals the AEAD key
on-chain via deliver, and returns only the deliver tx with
PAYMENT-RESPONSE -> buyer, who already holds the sealed ciphertext
from the quote phase, reads the revealed key on-chain, AEAD-decrypts,
validates the schema, and confirms; the escrow verdict (DELIVERED)
is the settlement.

Replay hardening (x402 Attack II shape): a payment proof is bound to
one escrow, one accept tx, one buyer, one amount/asset/payTo, one
request hash (method + resource + payload commitment), and one
server-issued nonce with expiry, and is
consumed atomically before delivery — the same PAYMENT-SIGNATURE
presented again (or concurrently) is rejected 409 and deliver runs
at most once. The spent-set can persist on disk with a TTL, so a
server restart does not reopen the replay window. The x402
payment-identifier extension is supported as an idempotency key:
same id + same request fingerprint returns the cached response,
same id + different fingerprint is rejected 409. The HTTP response never carries the sealed payload or
the key together (or at all): the key is public on-chain after
deliver and useless without the ciphertext only the buyer holds, so
a third party racing the claim learns nothing.

Honest scope: this is a PayProof escrow extension over the x402
challenge/retry shape, settled on Stellar testnet. It is not a
Coinbase facilitator integration and does not claim facilitator
compatibility. Funds are captured only after delivered data
verifies — that is the PayProof difference from a plain exact push
payment, and it is stated in the extension, not hidden.
"""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TX_RE = re.compile(r"^[0-9a-f]{64}$")


def b64json(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def unb64json(text):
    return json.loads(base64.b64decode(text).decode())


def commitment_hash(payload_hash, ciphertext_hash, key_hash, schema_id):
    """Hash the exact payload commitment the escrow locks against:
    plaintext, ciphertext, and key hashes plus the schema id. A
    payment for one commitment cannot be presented for another
    payload or schema, even on the same resource."""
    parts = [payload_hash, ciphertext_hash, key_hash]
    if not all(TX_RE.match(h or "") for h in parts):
        raise ValueError("commitment hashes must be 64-char hex")
    msg = "|".join(["payproof-commitment-v1", *parts, str(schema_id)])
    return hashlib.sha256(msg.encode()).hexdigest()


def request_hash(resource, escrow_id, nonce, amount, asset, pay_to,
                 contract, commitment, method="GET"):
    """Bind one payment proof to one resource request, its payment
    terms, and the exact payload commitment being served."""
    if not TX_RE.match(commitment or ""):
        raise ValueError("commitment must be a 64-char hex hash")
    msg = "|".join(["payproof-x402-v2", method, resource,
                    str(escrow_id), nonce, str(amount), asset, pay_to,
                    contract, commitment])
    return hashlib.sha256(msg.encode()).hexdigest()


def check_binding(payload, expected):
    """Pure binding check: every field of the payment proof must match
    the terms the server issued. `expected` keys: escrowId, buyer,
    amount, asset, payTo, contract, nonce, expiresAt, resource,
    commitmentHash, and method (default GET). Returns (ok, reason).
    On-chain state is checked by the caller."""
    try:
        inner = payload["payload"]
    except (TypeError, KeyError):
        return False, "missing payload"
    if payload.get("x402Version") != 2:
        return False, "x402Version"
    checks = [
        ("escrowId", expected["escrowId"]),
        ("buyer", expected["buyer"]),
        ("amount", str(expected["amount"])),
        ("asset", expected["asset"]),
        ("payTo", expected["payTo"]),
        ("contract", expected["contract"]),
        ("nonce", expected["nonce"]),
        ("commitmentHash", expected["commitmentHash"]),
    ]
    for field, want in checks:
        got = inner.get(field)
        if field == "amount":
            got = str(got) if got is not None else None
        if got != want:
            return False, f"binding mismatch: {field}"
    if not TX_RE.match(inner.get("acceptTx") or ""):
        return False, "acceptTx format"
    want_hash = request_hash(expected["resource"], expected["escrowId"],
                             expected["nonce"], expected["amount"],
                             expected["asset"], expected["payTo"],
                             expected["contract"],
                             expected["commitmentHash"],
                             expected.get("method", "GET"))
    if not hmac.compare_digest(inner.get("requestHash") or "", want_hash):
        return False, "binding mismatch: requestHash"
    if time.time() > expected["expiresAt"]:
        return False, "challenge expired"
    return True, "ok"

PAYMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def payment_identifier(payload, header_value=None):
    """x402 payment-identifier extension: header wins, else the
    payload extensions object. Returns (id_or_None, ok)."""
    pid = header_value
    if not pid and isinstance(payload, dict):
        ext = payload.get("extensions") or {}
        node = ext.get("payment-identifier") or {}
        if isinstance(node, dict):
            pid = node.get("id")
    if pid is None:
        return None, True
    return pid, bool(PAYMENT_ID_RE.match(pid or ""))


def payment_fingerprint(payload, method="GET", resource="/data/xlm-price"):
    inner = payload.get("payload", {}) if isinstance(payload, dict) else {}
    keys = ("escrowId", "acceptTx", "buyer", "amount", "asset",
            "payTo", "contract", "nonce", "commitmentHash",
            "requestHash")
    msg = "|".join(["payproof-payment-identifier-v1", method, resource]
                   + [str(inner.get(k)) for k in keys])
    return hashlib.sha256(msg.encode()).hexdigest()


def accept_tx_matches(envelope, contract, escrow_id, buyer):
    """True only if a decoded TransactionEnvelope is exactly one
    invoke_contract call to accept(escrow_id) on `contract`, sourced
    by `buyer` — not just any SUCCESS transaction. Handles the plain
    and fee-bump envelope shapes from stellar xdr decode."""
    try:
        node = envelope["tx"]
        if "fee_bump" in node:
            node = node["fee_bump"]["tx"]["inner_tx"]["tx"]["tx"]
        else:
            node = node["tx"]
        ops = node["operations"]
        if len(ops) != 1:
            return False
        op = ops[0]
        source = op.get("source_account") or node.get("source_account")
        call = op["body"]["invoke_host_function"]["host_function"][
            "invoke_contract"]
        return (source == buyer
                and call["contract_address"] == contract
                and call["function_name"] == "accept"
                and call["args"] == [{"u64": str(escrow_id)}])
    except (KeyError, TypeError, AttributeError):
        return False


class PersistentSpentStore:
    """Spent-set + payment-identifier cache, optionally on disk.

    Claims and cached responses carry an expiry (TTL); expired
    entries are pruned on every access. Writes are atomic
    (tmp file + rename) so a crash mid-write cannot truncate the
    store and reopen the replay window."""

    def __init__(self, path=None, ttl_seconds=86400):
        self.path = pathlib.Path(path) if path else None
        self.ttl = ttl_seconds
        self._data = {"claims": {}, "payment_ids": {}}
        if self.path and self.path.exists():
            try:
                loaded = json.loads(self.path.read_text())
                if isinstance(loaded, dict):
                    self._data["claims"] = loaded.get("claims", {})
                    self._data["payment_ids"] = loaded.get(
                        "payment_ids", {})
            except (json.JSONDecodeError, OSError):
                pass  # corrupt store: contract status still guards

    def _prune(self, now):
        self._data["claims"] = {
            k: v for k, v in self._data["claims"].items() if v > now}
        self._data["payment_ids"] = {
            k: v for k, v in self._data["payment_ids"].items()
            if v.get("expires", 0) > now}

    def _save(self):
        if not self.path:
            return
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data))
        os.replace(tmp, self.path)

    def claim(self, key, now=None):
        """Atomically (caller holds the server lock) consume key.
        Returns True if newly claimed, False if already spent."""
        now = time.time() if now is None else now
        self._prune(now)
        if key in self._data["claims"]:
            return False
        self._data["claims"][key] = now + self.ttl
        self._save()
        return True

    def peek(self, key, now=None):
        now = time.time() if now is None else now
        self._prune(now)
        return key in self._data["claims"]

    def payment_lookup(self, pid, now=None):
        now = time.time() if now is None else now
        self._prune(now)
        return self._data["payment_ids"].get(pid)

    def payment_store(self, pid, fingerprint, body, response,
                      now=None):
        now = time.time() if now is None else now
        self._prune(now)
        self._data["payment_ids"][pid] = {
            "fingerprint": fingerprint, "body": body,
            "response": response, "expires": now + self.ttl}
        self._save()


class SellerServer:
    """One-resource x402 seller. Callbacks supplied by the demo:

    requirements() -> dict for the 402 accepts[0]
    verify_payment(payload) -> bool (binding + on-chain escrow check)
    deliver() -> deliver_tx (reveals the key on-chain; the HTTP
                 response carries no sealed payload and no key)
    """

    def __init__(self, requirements, verify_payment, deliver,
                 spent_store_path=None, spent_ttl_seconds=86400):
        self.requirements = requirements
        self.verify_payment = verify_payment
        self.deliver = deliver
        self.transcript = []
        self.store = PersistentSpentStore(spent_store_path,
                                          spent_ttl_seconds)
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, code, obj, headers=()):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path != "/data/xlm-price":
                    self.send_response(404)
                    self.end_headers()
                    return
                sig = self.headers.get("PAYMENT-SIGNATURE")
                if not sig:
                    body = {
                        "x402Version": 2,
                        "error": "payment required",
                        "resource": {"url": "/data/xlm-price",
                                     "description": "XLM price report, "
                                     "AEAD-sealed, escrow-verified"},
                        "accepts": [outer.requirements()],
                    }
                    outer.transcript.append(
                        {"step": "402-challenge", "body": body})
                    self._json(402, body,
                               [("PAYMENT-REQUIRED", b64json(body))])
                    return
                try:
                    payload = unb64json(sig)
                    inner = payload["payload"]
                    claim = (inner["escrowId"], inner["acceptTx"],
                             inner["nonce"])
                except Exception:
                    self._json(400, {"error": "malformed payment proof"})
                    return
                outer.transcript.append(
                    {"step": "payment-retry", "payload": payload})
                pid, pid_ok = payment_identifier(
                    payload, self.headers.get("PAYMENT-IDENTIFIER"))
                if not pid_ok:
                    self._json(400, {"error": "invalid "
                                              "payment-identifier"})
                    return
                fingerprint = payment_fingerprint(payload)
                if pid:
                    with outer._lock:
                        cached = outer.store.payment_lookup(pid)
                    if cached is not None:
                        if cached["fingerprint"] != fingerprint:
                            outer.transcript.append(
                                {"step": "payment-id-conflict",
                                 "id": pid})
                            self._json(409, {"error": "payment-"
                                "identifier reused with different "
                                "request fingerprint"})
                            return
                        outer.transcript.append(
                            {"step": "payment-id-cached", "id": pid})
                        self._json(200, cached["body"],
                                   [("PAYMENT-RESPONSE",
                                     b64json(cached["response"]))])
                        return
                # Already-consumed proof: 409 without re-verifying
                # (escrow status has moved past PENDING by then).
                claim_key = "|".join(str(c) for c in claim)
                with outer._lock:
                    spent = outer.store.peek(claim_key)
                if spent:
                    outer.transcript.append(
                        {"step": "replay-rejected", "claim": claim})
                    self._json(409, {"error": "payment proof already "
                                              "consumed"})
                    return
                if not outer.verify_payment(payload):
                    self._json(402, {"error": "payment not verified"})
                    return
                # Consume exactly once, atomically, BEFORE delivery:
                # replayed or concurrent copies of the same proof lose.
                with outer._lock:
                    replay = not outer.store.claim(claim_key)
                if replay:
                    outer.transcript.append(
                        {"step": "replay-rejected", "claim": claim})
                    self._json(409, {"error": "payment proof already "
                                              "consumed"})
                    return
                try:
                    deliver_tx = outer.deliver()
                except Exception:
                    # Claim stays consumed (fail-closed): the deliver
                    # tx may have landed; buyer reads the key on-chain.
                    self._json(502, {"error": "delivery failed; check "
                                              "escrow state on-chain"})
                    return
                response = {
                    "success": True,
                    "transaction": deliver_tx,
                    "network": "stellar:testnet",
                    "payer": inner.get("buyer"),
                }
                body = {
                    "escrowId": inner["escrowId"],
                    "deliverTx": deliver_tx,
                    "note": "key revealed on-chain; decrypt the sealed "
                            "payload from the quote phase",
                }
                if pid:
                    with outer._lock:
                        outer.store.payment_store(
                            pid, fingerprint, body, response)
                outer.transcript.append(
                    {"step": "resource-delivered", "response": response})
                self._json(200, body,
                           [("PAYMENT-RESPONSE", b64json(response))])

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    def start(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.port}/data/xlm-price"

    def stop(self):
        self.httpd.shutdown()
