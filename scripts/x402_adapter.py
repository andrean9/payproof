#!/usr/bin/env python3
"""x402 adaptor for PayProof (HTTP 402, x402 v2 header names).

Flow: buyer GETs the resource -> 402 + PAYMENT-REQUIRED (base64 JSON:
scheme "exact", network "stellar:testnet", amount, asset, payTo, and
a PayProof escrow extension carrying the signed quote terms) -> buyer
locks the escrow on-chain (accept) and retries with PAYMENT-SIGNATURE
(base64 JSON naming the escrow + accept tx) -> server verifies the
accept tx on-chain, reveals the AEAD key via deliver, and returns the
sealed payload with PAYMENT-RESPONSE -> buyer AEAD-decrypts, validates
the schema, and confirms; the escrow verdict (DELIVERED) is the
settlement. Funds are captured only after delivered data verifies —
that is the PayProof difference from a plain exact push payment, and
it is stated in the extension, not hidden.

Honest scope: this is a PayProof escrow extension over the x402
challenge/retry shape, settled on Stellar testnet. It is not a
Coinbase facilitator integration and does not claim facilitator
compatibility.
"""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def b64json(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def unb64json(text):
    return json.loads(base64.b64decode(text).decode())


class SellerServer:
    """One-resource x402 seller. Callbacks supplied by the demo:

    requirements() -> dict for the 402 accepts[0]
    verify_payment(payload) -> bool (on-chain accept check)
    deliver() -> (sealed_bytes, key_hex, deliver_tx)
    """

    def __init__(self, requirements, verify_payment, deliver):
        self.requirements = requirements
        self.verify_payment = verify_payment
        self.deliver = deliver
        self.transcript = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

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
                    raw = json.dumps(body).encode()
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("PAYMENT-REQUIRED", b64json(body))
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                payload = unb64json(sig)
                outer.transcript.append(
                    {"step": "payment-retry", "payload": payload})
                if not outer.verify_payment(payload):
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"payment not verified"}')
                    return
                sealed, key_hex, deliver_tx = outer.deliver()
                response = {
                    "success": True,
                    "transaction": deliver_tx,
                    "network": "stellar:testnet",
                    "payer": payload["payload"].get("buyer"),
                }
                body = {
                    "sealedPayload": base64.b64encode(sealed).decode(),
                    "key": key_hex,
                    "escrowId": payload["payload"]["escrowId"],
                }
                outer.transcript.append(
                    {"step": "resource-delivered", "response": response})
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("PAYMENT-RESPONSE", b64json(response))
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    def start(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.port}/data/xlm-price"

    def stop(self):
        self.httpd.shutdown()
