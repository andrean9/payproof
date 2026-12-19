#!/usr/bin/env python3
"""Local JSON-RPC bridge to Stellar testnet RPC.

The Stellar CLI cannot traverse some HTTP proxies; curl/python can.
This bridge lets `stellar --rpc-url http://127.0.0.1:8899` work behind
such a proxy. Testnet only, no keys pass through it.
"""
import http.server
import os
import subprocess

UPSTREAM = os.environ.get("PAYPROOF_RPC_UPSTREAM", "https://soroban-testnet.stellar.org")
PORT = int(os.environ.get("PAYPROOF_BRIDGE_PORT", "8899"))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        # curl traverses the egress proxy reliably where urllib does not.
        p = subprocess.run(
            ["curl", "-s", "-m", "60", "-w", "\n%{http_code}",
             "-X", "POST", UPSTREAM,
             "-H", "Content-Type: application/json",
             "--data-binary", "@-"],
            input=body, capture_output=True)
        out = p.stdout
        data, _, code_s = out.rpartition(b"\n")
        code = int(code_s or 502)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
