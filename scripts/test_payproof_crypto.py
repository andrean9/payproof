#!/usr/bin/env python3
import unittest

from payproof_crypto import (_poly1305_mac, aead_decrypt, aead_encrypt,
                             valid_json_price_report)


class AeadTest(unittest.TestCase):
    def test_rfc8439_poly1305_vector(self):
        key = bytes.fromhex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        tag = _poly1305_mac(key, b"Cryptographic Forum Research Group")
        self.assertEqual(
            tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_roundtrip_and_tamper(self):
        key, nonce = bytes([7]) * 32, bytes([3]) * 12
        plain = b'{"symbol":"XLM","price":"0.42","source":"payproof-demo"}'
        sealed = aead_encrypt(key, nonce, plain)
        self.assertEqual(len(sealed), len(plain) + 16)
        self.assertEqual(aead_decrypt(key, nonce, sealed), plain)
        tampered = bytes([sealed[0] ^ 1]) + sealed[1:]
        self.assertIsNone(aead_decrypt(key, nonce, tampered))
        tag_tampered = sealed[:-1] + bytes([sealed[-1] ^ 1])
        self.assertIsNone(aead_decrypt(key, nonce, tag_tampered))
        self.assertIsNone(aead_decrypt(bytes([9]) * 32, nonce, sealed))


class SchemaTest(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(valid_json_price_report(
            b'{"symbol":"XLM","price":"0.42","source":"payproof-demo"}'))

    def test_rejects(self):
        for bad in (b"{symbol:XLM,price:0.42,source:demo-feed-123}",
                    b'{"symbol":"XLM","price":"0.42"}',
                    b'{"symbol":"XLM","price":"free","source":"demo"}',
                    b'{"symbol":"XLM","price":"0.00","source":"demo"}',
                    b'{"symbol":"XLM","price":0.42,"source":"demo-feed"}'):
            self.assertFalse(valid_json_price_report(bad), bad)


if __name__ == "__main__":
    unittest.main()
