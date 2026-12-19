#!/usr/bin/env python3
"""Replay/binding tests for the x402 adaptor (Attack II shape).

A payment proof must settle exactly one resource delivery: the same
PAYMENT-SIGNATURE replayed sequentially or concurrently is rejected,
proofs with wrong buyer/amount/nonce/request-hash are rejected by
the binding check, and the HTTP response never carries the sealed
payload or the AEAD key.
"""
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from x402_adapter import (PersistentSpentStore, SellerServer,
                          accept_tx_matches, b64json, check_binding,
                          commitment_hash, request_hash)

COMMITMENT = commitment_hash("11" * 32, "22" * 32, "33" * 32, 1)
EXPECTED = {"escrowId": 7, "buyer": "GBUYER", "amount": "10000000",
            "asset": "CTOKEN", "payTo": "GSELLER",
            "contract": "CCONTRACT", "nonce": "nonce-abc",
            "expiresAt": int(time.time()) + 600,
            "resource": "/data/xlm-price", "method": "GET",
            "commitmentHash": COMMITMENT}


def proof(**over):
    inner = {"escrowId": 7, "acceptTx": "aa" * 32, "buyer": "GBUYER",
             "amount": "10000000", "asset": "CTOKEN",
             "payTo": "GSELLER", "contract": "CCONTRACT",
             "nonce": "nonce-abc", "commitmentHash": COMMITMENT,
             "requestHash": request_hash(
                 "/data/xlm-price", 7, "nonce-abc", "10000000",
                 "CTOKEN", "GSELLER", "CCONTRACT", COMMITMENT)}
    inner.update(over)
    return {"x402Version": 2, "payload": inner}


class BindingTest(unittest.TestCase):
    def test_valid_proof_passes(self):
        ok, _ = check_binding(proof(), EXPECTED)
        self.assertTrue(ok)

    def test_wrong_buyer_rejected(self):
        ok, reason = check_binding(proof(buyer="GATTACKER"), EXPECTED)
        self.assertFalse(ok)
        self.assertIn("buyer", reason)

    def test_wrong_amount_rejected(self):
        ok, _ = check_binding(proof(amount="1"), EXPECTED)
        self.assertFalse(ok)

    def test_wrong_escrow_rejected(self):
        ok, _ = check_binding(proof(escrowId=8), EXPECTED)
        self.assertFalse(ok)

    def test_wrong_nonce_rejected(self):
        ok, _ = check_binding(proof(nonce="nonce-other"), EXPECTED)
        self.assertFalse(ok)

    def test_wrong_request_hash_rejected(self):
        ok, _ = check_binding(proof(requestHash="00" * 32), EXPECTED)
        self.assertFalse(ok)

    def test_wrong_commitment_rejected(self):
        # Even a self-consistent request hash for another payload
        # commitment must not pass for the commitment being served.
        other = commitment_hash("44" * 32, "22" * 32, "33" * 32, 1)
        ok, reason = check_binding(proof(
            commitmentHash=other,
            requestHash=request_hash(
                "/data/xlm-price", 7, "nonce-abc", "10000000",
                "CTOKEN", "GSELLER", "CCONTRACT", other)), EXPECTED)
        self.assertFalse(ok)
        self.assertIn("commitmentHash", reason)

    def test_wrong_schema_commitment_rejected(self):
        other = commitment_hash("11" * 32, "22" * 32, "33" * 32, 2)
        ok, _ = check_binding(proof(commitmentHash=other), EXPECTED)
        self.assertFalse(ok)

    def test_wrong_method_or_resource_hash_rejected(self):
        for resource, method in [("/data/other", "GET"),
                                 ("/data/xlm-price", "POST")]:
            ok, _ = check_binding(proof(requestHash=request_hash(
                resource, 7, "nonce-abc", "10000000", "CTOKEN",
                "GSELLER", "CCONTRACT", COMMITMENT, method)), EXPECTED)
            self.assertFalse(ok)

    def test_bad_accept_tx_rejected(self):
        ok, _ = check_binding(proof(acceptTx="not-a-tx"), EXPECTED)
        self.assertFalse(ok)

    def test_expired_challenge_rejected(self):
        exp = dict(EXPECTED, expiresAt=int(time.time()) - 1)
        ok, reason = check_binding(proof(), exp)
        self.assertFalse(ok)
        self.assertIn("expired", reason)


class ReplayTest(unittest.TestCase):
    def setUp(self):
        self.deliveries = 0
        self.lock = threading.Lock()

        def verify(payload):
            ok, _ = check_binding(payload, EXPECTED)
            return ok

        def deliver():
            with self.lock:
                self.deliveries += 1
            return "cd" * 32

        self.server = SellerServer(lambda: {}, verify, deliver)
        self.url = self.server.start()

    def tearDown(self):
        self.server.stop()

    def get(self, sig, headers=None):
        req = urllib.request.Request(
            self.url, headers={"PAYMENT-SIGNATURE": sig,
                               **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_replay_rejected_deliver_once(self):
        sig = b64json(proof())
        code, body = self.get(sig)
        self.assertEqual(code, 200)
        self.assertNotIn("key", body)
        self.assertNotIn("sealedPayload", body)
        for _ in range(2):
            code, _ = self.get(sig)
            self.assertEqual(code, 409)
        self.assertEqual(self.deliveries, 1)

    def test_concurrent_replay_one_wins(self):
        sig = b64json(proof())
        codes = []
        threads = [threading.Thread(
            target=lambda: codes.append(self.get(sig)[0]))
            for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(codes.count(200), 1)
        self.assertEqual(codes.count(409), 7)
        self.assertEqual(self.deliveries, 1)

    def test_non_buyer_proof_rejected_no_delivery(self):
        code, _ = self.get(b64json(proof(buyer="GATTACKER")))
        self.assertEqual(code, 402)
        self.assertEqual(self.deliveries, 0)

    def test_malformed_proof_400(self):
        code, _ = self.get(b64json({"nope": 1}))
        self.assertEqual(code, 400)
        self.assertEqual(self.deliveries, 0)


class PersistentSpentSetTest(unittest.TestCase):
    def make_server(self, path, deliveries):
        def verify(payload):
            ok, _ = check_binding(payload, EXPECTED)
            return ok

        def deliver():
            deliveries.append(1)
            return "cd" * 32

        return SellerServer(lambda: {}, verify, deliver,
                            spent_store_path=path,
                            spent_ttl_seconds=3600)

    def get(self, server, sig, headers=None):
        req = urllib.request.Request(
            server.url if hasattr(server, "url") else server,
            headers={"PAYMENT-SIGNATURE": sig, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_replay_still_409_after_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/spent.json"
            deliveries = []
            s1 = self.make_server(path, deliveries)
            url = s1.start()
            sig = b64json(proof())
            self.assertEqual(self.get(url, sig)[0], 200)
            s1.stop()
            # New process shape: fresh server, same store file.
            s2 = self.make_server(path, deliveries)
            url2 = s2.start()
            try:
                self.assertEqual(self.get(url2, sig)[0], 409)
            finally:
                s2.stop()
            self.assertEqual(len(deliveries), 1)

    def test_ttl_prunes_expired_claims(self):
        store = PersistentSpentStore(ttl_seconds=10)
        self.assertTrue(store.claim("k", now=1000))
        self.assertFalse(store.claim("k", now=1005))
        self.assertTrue(store.claim("k", now=1011))  # expired, pruned


class PaymentIdentifierTest(unittest.TestCase):
    PID = {"PAYMENT-IDENTIFIER": "pay-id-1234567890abcdef"}

    def setUp(self):
        self.deliveries = 0

        def verify(payload):
            ok, _ = check_binding(payload, EXPECTED)
            return ok

        def deliver():
            self.deliveries += 1
            return "cd" * 32

        self.tmp = tempfile.TemporaryDirectory()
        self.server = SellerServer(
            lambda: {}, verify, deliver,
            spent_store_path=f"{self.tmp.name}/spent.json")
        self.url = self.server.start()

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def get(self, sig, headers=None):
        req = urllib.request.Request(
            self.url, headers={"PAYMENT-SIGNATURE": sig,
                               **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_same_id_same_fingerprint_cached(self):
        sig = b64json(proof())
        code1, body1 = self.get(sig, self.PID)
        code2, body2 = self.get(sig, self.PID)
        self.assertEqual((code1, code2), (200, 200))
        self.assertEqual(body1, body2)
        self.assertEqual(self.deliveries, 1)

    def test_same_id_different_fingerprint_409(self):
        self.assertEqual(self.get(b64json(proof()), self.PID)[0], 200)
        other = b64json(proof(acceptTx="bb" * 32))
        self.assertEqual(self.get(other, self.PID)[0], 409)
        self.assertEqual(self.deliveries, 1)

    def test_invalid_payment_id_400(self):
        code, _ = self.get(b64json(proof()),
                           {"PAYMENT-IDENTIFIER": "short"})
        self.assertEqual(code, 400)
        self.assertEqual(self.deliveries, 0)


def envelope(fn="accept", escrow=7, contract="CCONTRACT",
             source="GBUYER"):
    return {"tx": {"tx": {"source_account": source, "operations": [
        {"source_account": None, "body": {"invoke_host_function": {
            "host_function": {"invoke_contract": {
                "contract_address": contract, "function_name": fn,
                "args": [{"u64": str(escrow)}]}}}}}]}}}


class AcceptTxProofTest(unittest.TestCase):
    def test_exact_accept_call_matches(self):
        self.assertTrue(accept_tx_matches(
            envelope(), "CCONTRACT", 7, "GBUYER"))

    def test_other_success_tx_rejected(self):
        for env in (envelope(fn="quote"), envelope(escrow=8),
                    envelope(contract="COTHER"),
                    envelope(source="GATTACKER"), {"tx": {}}):
            self.assertFalse(accept_tx_matches(
                env, "CCONTRACT", 7, "GBUYER"))


if __name__ == "__main__":
    unittest.main()
