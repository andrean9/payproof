//! ChaCha20-Poly1305 AEAD (RFC 8439), implemented for Soroban's
//! no_std environment so the contract itself can verify the Poly1305
//! tag during a dispute. AAD is a fixed domain separator; integrity of
//! the escrow terms additionally comes from the on-chain hash
//! commitments (plaintext, ciphertext, key).

pub const AAD: &[u8] = b"payproof-v3";
pub const TAG_LEN: usize = 16;
pub const MAX_PLAIN: usize = 4096;

fn load32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state: [u32; 16] = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        load32(&key[0..4]), load32(&key[4..8]), load32(&key[8..12]),
        load32(&key[12..16]), load32(&key[16..20]), load32(&key[20..24]),
        load32(&key[24..28]), load32(&key[28..32]),
        counter, load32(&nonce[0..4]), load32(&nonce[4..8]),
        load32(&nonce[8..12]),
    ];
    let initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn chacha_xor(key: &[u8; 32], nonce: &[u8; 12], data: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 1;
    let mut offset = 0;
    while offset < data.len() {
        let stream = chacha_block(key, nonce, counter);
        let n = core::cmp::min(64, data.len() - offset);
        for i in 0..n {
            out[offset + i] = data[offset + i] ^ stream[i];
        }
        offset += n;
        counter += 1;
    }
}

// --- Poly1305 with 64-bit limbs, modulus 2^130 - 5 ---

fn add_limbs(a: &mut [u64; 5], b: &[u64; 5]) {
    let mut carry: u128 = 0;
    for i in 0..5 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        a[i] = v as u64;
        carry = v >> 64;
    }
}

/// Reduce a 320-bit value modulo 2^130 - 5 into 3 limbs.
fn reduce(mut v: [u64; 5]) -> [u64; 3] {
    // Fold bits above 130: high * 5 added to low, repeat until small.
    for _ in 0..4 {
        // high = v >> 130
        let mut high = [0u64; 5];
        for i in 0..5 {
            let src = i + 2;
            if src < 5 {
                high[i] = v[src] >> 2;
                if src + 1 < 5 {
                    high[i] |= v[src + 1] << 62;
                }
            }
        }
        if high == [0; 5] {
            break;
        }
        // low = v & (2^130 - 1)
        let mut low = [0u64; 5];
        low[0] = v[0];
        low[1] = v[1];
        low[2] = v[2] & 0x3;
        // v = low + high * 5
        let mut carry: u128 = 0;
        for i in 0..5 {
            let x = high[i] as u128 * 5 + carry;
            high[i] = x as u64;
            carry = x >> 64;
        }
        add_limbs(&mut low, &high);
        v = low;
    }
    // Final conditional subtraction of p = 2^130 - 5.
    let p: [u64; 3] = [u64::MAX - 4, u64::MAX, 0x3];
    let mut acc = [v[0], v[1], v[2]];
    if acc[2] > p[2]
        || (acc[2] == p[2] && (acc[1] > p[1] || (acc[1] == p[1] && acc[0] >= p[0])))
    {
        let mut borrow: i128 = 0;
        for i in 0..3 {
            let x = acc[i] as i128 - p[i] as i128 - borrow;
            if x < 0 {
                acc[i] = (x + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                acc[i] = x as u64;
                borrow = 0;
            }
        }
    }
    acc
}

fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r.copy_from_slice(&key[0..16]);
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4] &= 252;
    r[8] &= 252;
    r[12] &= 252;
    let r_limbs: [u64; 2] = [
        u64::from_le_bytes(r[0..8].try_into().unwrap()),
        u64::from_le_bytes(r[8..16].try_into().unwrap()),
    ];
    let s: [u64; 2] = [
        u64::from_le_bytes(key[16..24].try_into().unwrap()),
        u64::from_le_bytes(key[24..32].try_into().unwrap()),
    ];
    let mut acc: [u64; 3] = [0; 3];
    let mut offset = 0;
    while offset < msg.len() {
        let n = core::cmp::min(16, msg.len() - offset);
        let mut block = [0u8; 17];
        block[..n].copy_from_slice(&msg[offset..offset + n]);
        block[n] = 1;
        let mut sum = [0u64; 5];
        sum[0] = acc[0];
        sum[1] = acc[1];
        sum[2] = acc[2];
        let mut bl = [0u64; 5];
        bl[0] = u64::from_le_bytes(block[0..8].try_into().unwrap());
        bl[1] = u64::from_le_bytes(block[8..16].try_into().unwrap());
        bl[2] = block[16] as u64;
        add_limbs(&mut sum, &bl);
        // acc = (acc + block) * r mod p; sum < 2^131, r < 2^124.
        let mut prod = [0u64; 5];
        for i in 0..3 {
            let mut carry: u128 = 0;
            for j in 0..2 {
                let idx = i + j;
                let v = sum[i] as u128 * r_limbs[j] as u128
                    + prod[idx] as u128
                    + carry;
                prod[idx] = v as u64;
                carry = v >> 64;
            }
            let mut idx = i + 2;
            while carry > 0 && idx < 5 {
                let v = prod[idx] as u128 + carry;
                prod[idx] = v as u64;
                carry = v >> 64;
                idx += 1;
            }
        }
        acc = reduce(prod);
        offset += n;
    }
    // tag = (acc + s) mod 2^128
    let mut tag = [0u8; 16];
    let mut carry: u128 = 0;
    for i in 0..2 {
        let v = acc[i] as u128 + s[i] as u128 + carry;
        tag[i * 8..i * 8 + 8].copy_from_slice(&(v as u64).to_le_bytes());
        carry = v >> 64;
    }
    tag
}

fn mac_data(aad: &[u8], ciphertext: &[u8]) -> ([u8; 16 + MAX_PLAIN + 16 + 32], usize) {
    // aad || pad16 || ciphertext || pad16 || len(aad) || len(ct)
    let mut buf = [0u8; 16 + MAX_PLAIN + 16 + 32];
    let mut pos = 0;
    buf[pos..pos + aad.len()].copy_from_slice(aad);
    pos += aad.len();
    pos += (16 - (aad.len() % 16)) % 16;
    buf[pos..pos + ciphertext.len()].copy_from_slice(ciphertext);
    pos += ciphertext.len();
    pos += (16 - (ciphertext.len() % 16)) % 16;
    buf[pos..pos + 8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    pos += 8;
    buf[pos..pos + 8].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    pos += 8;
    (buf, pos)
}

/// Encrypt: returns (ciphertext||tag, len).
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plain: &[u8],
) -> ([u8; MAX_PLAIN + TAG_LEN], usize) {
    let mut out = [0u8; MAX_PLAIN + TAG_LEN];
    chacha_xor(key, nonce, plain, &mut out[..plain.len()]);
    let poly_key_full = chacha_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let (buf, n) = mac_data(AAD, &out[..plain.len()]);
    let tag = poly1305_mac(&poly_key, &buf[..n]);
    out[plain.len()..plain.len() + TAG_LEN].copy_from_slice(&tag);
    (out, plain.len() + TAG_LEN)
}

/// Decrypt ciphertext||tag; None if the tag does not verify (tamper).
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    sealed: &[u8],
) -> Option<([u8; MAX_PLAIN], usize)> {
    if sealed.len() < TAG_LEN || sealed.len() > MAX_PLAIN + TAG_LEN {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let poly_key_full = chacha_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let (buf, n) = mac_data(AAD, ct);
    let expected = poly1305_mac(&poly_key, &buf[..n]);
    // Constant-time compare.
    let mut diff: u8 = 0;
    for i in 0..TAG_LEN {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut out = [0u8; MAX_PLAIN];
    chacha_xor(key, nonce, ct, &mut out[..ct.len()]);
    Some((out, ct.len()))
}

#[cfg(test)]
fn encrypt_with_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plain: &[u8],
    aad: &[u8],
) -> ([u8; MAX_PLAIN + TAG_LEN], usize) {
    let mut out = [0u8; MAX_PLAIN + TAG_LEN];
    chacha_xor(key, nonce, plain, &mut out[..plain.len()]);
    let poly_key_full = chacha_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let (buf, n) = mac_data(aad, &out[..plain.len()]);
    let tag = poly1305_mac(&poly_key, &buf[..n]);
    out[plain.len()..plain.len() + TAG_LEN].copy_from_slice(&tag);
    (out, plain.len() + TAG_LEN)
}

#[cfg(test)]
fn decrypt_with_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    sealed: &[u8],
    aad: &[u8],
) -> Option<([u8; MAX_PLAIN], usize)> {
    if sealed.len() < TAG_LEN || sealed.len() > MAX_PLAIN + TAG_LEN {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let poly_key_full = chacha_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_key_full[..32]);
    let (buf, n) = mac_data(aad, ct);
    let expected = poly1305_mac(&poly_key, &buf[..n]);
    let mut diff: u8 = 0;
    for i in 0..TAG_LEN {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut out = [0u8; MAX_PLAIN];
    chacha_xor(key, nonce, ct, &mut out[..ct.len()]);
    Some((out, ct.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        let bytes = s.as_bytes();
        for i in 0..s.len() / 2 {
            let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let bytes = s.as_bytes();
        let mut out = [0u8; N];
        for i in 0..N {
            let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn rfc8439_full_aead_vector() {
        // RFC 8439 section 2.8.2 AEAD_CHACHA20_POLY1305 vector.
        let key: [u8; 32] = unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        );
        let nonce: [u8; 12] = unhex("070000004041424344454647");
        let aad: [u8; 12] = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could \
                      offer you only one tip for the future, sunscreen \
                      would be it.";
        let (sealed, n) = encrypt_with_aad(&key, &nonce, plain, &aad);
        let expected: [u8; 130] = unhex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee",
            "62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b6",
            "7ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585",
            "808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691"
        ));
        assert_eq!(&sealed[..n], &expected[..]);
        let (out, m) = decrypt_with_aad(&key, &nonce, &sealed[..n], &aad).unwrap();
        assert_eq!(&out[..m], &plain[..]);
    }

    #[test]
    fn differential_fixed_vector() {
        // Same fixed vector asserted in scripts/test_payproof_crypto.py;
        // Rust contract and Python agent must agree byte for byte.
        let (sealed, n) = encrypt(
            &[7u8; 32],
            &[3u8; 12],
            b"{\"symbol\":\"XLM\",\"price\":\"0.42\",\"source\":\"payproof-demo\"}",
        );
        let expected: [u8; 72] = unhex(concat!(
            "90843e1efbf637957b01b38587a44a1ddee469dadfee859732bafcff6ae",
            "8048c79b6714d82631625fc9328be94a25a7ad1901adbad1173d4d38202",
            "3b16a6643dc6f5ffb07a0b3c89"
        ));
        assert_eq!(&sealed[..n], &expected[..]);
    }

    #[test]
    fn rfc8439_poly1305_vector() {
        // RFC 8439 section 2.5.2 Poly1305 one-time-auth vector.
        let poly_key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut key = [0u8; 32];
        key.copy_from_slice(&poly_key[..32]);
        let tag = poly1305_mac(&key, b"Cryptographic Forum Research Group");
        assert_eq!(
            tag,
            [0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
             0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9]
        );
    }

    #[test]
    fn roundtrip_and_tamper() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let plain = b"{\"symbol\":\"XLM\",\"price\":\"0.42\",\"source\":\"payproof-demo\"}";
        let (sealed, n) = encrypt(&key, &nonce, plain);
        let (out, m) = decrypt(&key, &nonce, &sealed[..n]).unwrap();
        assert_eq!(&out[..m], plain);
        let mut tampered = sealed;
        tampered[0] ^= 1;
        assert!(decrypt(&key, &nonce, &tampered[..n]).is_none());
        let mut tag_tampered = sealed;
        tag_tampered[n - 1] ^= 1;
        assert!(decrypt(&key, &nonce, &tag_tampered[..n]).is_none());
        assert!(decrypt(&[9u8; 32], &nonce, &sealed[..n]).is_none());
    }
}
