#!/usr/bin/env python3
import unittest

from payproof_crypto import (_aead_decrypt_with_aad,
                             _aead_encrypt_with_aad, _poly1305_mac,
                             aead_decrypt, aead_encrypt,
                             valid_json_price_report)


class AeadTest(unittest.TestCase):
    def test_rfc8439_poly1305_vector(self):
        key = bytes.fromhex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        tag = _poly1305_mac(key, b"Cryptographic Forum Research Group")
        self.assertEqual(
            tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_rfc8439_full_aead_vector(self):
        # RFC 8439 section 2.8.2 AEAD_CHACHA20_POLY1305 vector.
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f"
            "909192939495969798999a9b9c9d9e9f")
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plain = (b"Ladies and Gentlemen of the class of '99: If I could "
                 b"offer you only one tip for the future, sunscreen "
                 b"would be it.")
        sealed = _aead_encrypt_with_aad(key, nonce, plain, aad)
        self.assertEqual(
            sealed.hex(),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee"
            "62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b6"
            "7ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585"
            "808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
            "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(
            _aead_decrypt_with_aad(key, nonce, sealed, aad), plain)

    def test_differential_fixed_vector(self):
        # Same fixed vector asserted in contracts/payproof/src/aead.rs;
        # Python agent and Rust contract must agree byte for byte.
        sealed = aead_encrypt(
            bytes([7]) * 32, bytes([3]) * 12,
            b'{"symbol":"XLM","price":"0.42","source":"payproof-demo"}')
        self.assertEqual(
            sealed.hex(),
            "90843e1efbf637957b01b38587a44a1ddee469dadfee859732bafcff6ae"
            "8048c79b6714d82631625fc9328be94a25a7ad1901adbad1173d4d38202"
            "3b16a6643dc6f5ffb07a0b3c89")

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
