#!/usr/bin/env python3
"""ChaCha20-Poly1305 AEAD (RFC 8439) + payload schema validation.

Pure-Python agent-side implementation matching contracts/payproof/
src/aead.rs byte for byte (AAD = b"payproof-v3"). Cross-checked
against the RFC 8439 Poly1305 vector in test_payproof_crypto.py and
against the contract in dispute on testnet.
"""
import json
import re
import struct

AAD = b"payproof-v3"
TAG_LEN = 16


def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl(s[b] ^ s[c], 7)


def _chacha_block(key, nonce, counter):
    consts = b"expand 32-byte k"
    state = list(struct.unpack("<4I", consts) + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))
    work = state[:]
    for _ in range(10):
        _quarter(work, 0, 4, 8, 12)
        _quarter(work, 1, 5, 9, 13)
        _quarter(work, 2, 6, 10, 14)
        _quarter(work, 3, 7, 11, 15)
        _quarter(work, 0, 5, 10, 15)
        _quarter(work, 1, 6, 11, 12)
        _quarter(work, 2, 7, 8, 13)
        _quarter(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((w + s) & 0xFFFFFFFF)
                                  for w, s in zip(work, state)])


def _chacha_xor(key, nonce, data):
    out = bytearray()
    counter = 1
    for off in range(0, len(data), 64):
        stream = _chacha_block(key, nonce, counter)
        chunk = data[off:off + 64]
        out.extend(c ^ s for c, s in zip(chunk, stream))
        counter += 1
    return bytes(out)


def _poly1305_mac(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _mac_data(aad, ciphertext):
    def pad(b):
        return b"\x00" * ((16 - len(b) % 16) % 16)
    return (aad + pad(aad) + ciphertext + pad(ciphertext)
            + struct.pack("<Q", len(aad))
            + struct.pack("<Q", len(ciphertext)))


def _aead_encrypt_with_aad(key, nonce, plain, aad):
    assert len(key) == 32 and len(nonce) == 12
    ct = _chacha_xor(key, nonce, plain)
    poly_key = _chacha_block(key, nonce, 0)[:32]
    return ct + _poly1305_mac(poly_key, _mac_data(aad, ct))


def aead_encrypt(key, nonce, plain):
    """Return sealed = ciphertext || Poly1305 tag (AAD = payproof-v3)."""
    return _aead_encrypt_with_aad(key, nonce, plain, AAD)


def _aead_decrypt_with_aad(key, nonce, sealed, aad):
    assert len(key) == 32 and len(nonce) == 12
    if len(sealed) < TAG_LEN:
        return None
    ct, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    poly_key = _chacha_block(key, nonce, 0)[:32]
    expected = _poly1305_mac(poly_key, _mac_data(aad, ct))
    diff = 0
    for a, b in zip(expected, tag):
        diff |= a ^ b
    if diff:
        return None
    return _chacha_xor(key, nonce, ct)


def aead_decrypt(key, nonce, sealed):
    """Return plaintext, or None if the tag fails (tamper/wrong key)."""
    return _aead_decrypt_with_aad(key, nonce, sealed, AAD)


# --- schema 1: JSON price report, real parse + required sane fields ---

_SYMBOL = re.compile(r"^[A-Za-z0-9-]{1,16}$")
_PRICE = re.compile(r"^[0-9]+(\.[0-9]+)?$")


def valid_json_price_report(plain: bytes) -> bool:
    if len(plain) < 16:
        return False
    try:
        obj = json.loads(plain.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(obj, dict):
        return False
    symbol, price, source = obj.get("symbol"), obj.get("price"), obj.get("source")
    if not all(isinstance(v, str) for v in (symbol, price, source)):
        return False
    if not _SYMBOL.match(symbol):
        return False
    if len(price) > 32 or not _PRICE.match(price) or float(price) <= 0:
        return False
    if not (3 <= len(source) <= 64) or not all(0x20 <= ord(c) <= 0x7E
                                               for c in source):
        return False
    return True
