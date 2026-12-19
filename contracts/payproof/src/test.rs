#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, Ledger,
    },
    token::{StellarAssetClient, TokenClient},
    Address, Bytes, Env,
};

const T0: u64 = 1_700_000_000;
const PAYLOAD: &[u8] = b"{\"symbol\":\"XLM\",\"price\":\"0.42\",\"source\":\"payproof-demo\"}";
const KEY: [u8; 32] = [7u8; 32];
const NONCE: [u8; 12] = [3u8; 12];
const REQ_NONCE: [u8; 16] = [5u8; 16];

struct Fixture {
    env: Env,
    contract: PayProofClient<'static>,
    contract_id: Address,
    token: Address,
    buyer: Address,
    seller: Address,
}

fn setup() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let token = sac.address();
    let buyer = Address::generate(&env);
    let seller = Address::generate(&env);
    StellarAssetClient::new(&env, &token).mint(&buyer, &10_000);
    let contract_id = env.register(PayProof, ());
    Fixture {
        contract: PayProofClient::new(&env, &contract_id),
        contract_id,
        env,
        token,
        buyer,
        seller,
    }
}

fn sha(env: &Env, data: &[u8]) -> BytesN<32> {
    env.crypto().sha256(&Bytes::from_slice(env, data)).into()
}

fn sha_bytes(env: &Env, data: &Bytes) -> BytesN<32> {
    env.crypto().sha256(data).into()
}

fn encrypt(env: &Env, key: &[u8; 32], plain: &[u8]) -> Bytes {
    let (sealed, n) = aead::encrypt(key, &NONCE, plain);
    Bytes::from_slice(env, &sealed[..n])
}

fn nonce(env: &Env) -> BytesN<12> {
    BytesN::from_array(env, &NONCE)
}

fn req_nonce(env: &Env) -> BytesN<16> {
    BytesN::from_array(env, &REQ_NONCE)
}

fn balance(f: &Fixture, who: &Address) -> i128 {
    TokenClient::new(&f.env, &f.token).balance(who)
}

/// Create an honest escrow for PAYLOAD under KEY; returns id.
fn create_honest(f: &Fixture, deadline: u64, challenge: u64) -> u64 {
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    let id = f.contract.quote(
        &f.buyer,
        &f.seller,
        &f.token,
        &100,
        &sha(&f.env, PAYLOAD),
        &sha_bytes(&f.env, &ct),
        &sha(&f.env, &KEY),
        &SCHEMA_JSON_OBJECT,
        &(PAYLOAD.len() as u32),
        &nonce(&f.env), &req_nonce(&f.env),
        &deadline,
        &challenge,
    );
    f.contract.accept(&id)
}

#[test]
fn delivered_via_confirm_releases_funds() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    assert_eq!(balance(&f, &f.buyer), 9_900);
    let status = f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    assert_eq!(status, STATUS_KEY_REVEALED);
    assert_eq!(balance(&f, &f.seller), 0);
    assert_eq!(f.contract.confirm(&id), STATUS_DELIVERED);
    assert_eq!(balance(&f, &f.seller), 100);
    assert_eq!(f.contract.get(&id).status, STATUS_DELIVERED);
}

#[test]
fn delivered_via_finalize_after_challenge_window() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    assert!(f.contract.try_finalize(&id).is_err());
    f.env.ledger().set_timestamp(T0 + 601);
    assert_eq!(f.contract.finalize(&id), STATUS_DELIVERED);
    assert_eq!(balance(&f, &f.seller), 100);
}

#[test]
fn wrong_key_refunds_buyer_immediately() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    let status = f.contract.deliver(&id, &BytesN::from_array(&f.env, &[9u8; 32]));
    assert_eq!(status, STATUS_REFUNDED);
    assert_eq!(balance(&f, &f.buyer), 10_000);
    assert_eq!(balance(&f, &f.seller), 0);
}

#[test]
fn expired_deadline_refunds_buyer() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    assert!(f.contract.try_expire(&id).is_err());
    f.env.ledger().set_timestamp(T0 + 3601);
    assert_eq!(f.contract.expire(&id), STATUS_EXPIRED);
    assert_eq!(balance(&f, &f.buyer), 10_000);
}

#[test]
fn dispute_fraud_payload_refunds_buyer() {
    // Seller commits to PAYLOAD hash but encrypts garbage of same length.
    let f = setup();
    let garbage = b"{\"symbol\":\"XLM\",\"price\":\"9999\",\"source\":\"fake-data-123\"}";
    assert_eq!(garbage.len(), PAYLOAD.len());
    let ct = encrypt(&f.env, &KEY, garbage);
    let id = f.contract.quote(
        &f.buyer, &f.seller, &f.token, &100,
        &sha(&f.env, PAYLOAD),
        &sha_bytes(&f.env, &ct),
        &sha(&f.env, &KEY),
        &SCHEMA_JSON_OBJECT, &(PAYLOAD.len() as u32), &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600,
    );
    f.contract.accept(&id);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    assert_eq!(f.contract.dispute(&id, &ct), STATUS_REFUNDED);
    assert_eq!(balance(&f, &f.buyer), 10_000);
    assert_eq!(balance(&f, &f.seller), 0);
}

#[test]
fn dispute_honest_payload_releases_to_seller() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    assert_eq!(f.contract.dispute(&id, &ct), STATUS_DELIVERED);
    assert_eq!(balance(&f, &f.seller), 100);
}

#[test]
fn dispute_wrong_ciphertext_is_rejected() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    let fake_ct = Bytes::from_slice(&f.env, &[1u8; 72]);
    assert!(f.contract.try_dispute(&id, &fake_ct).is_err());
    // Escrow still settleable honestly afterwards.
    assert_eq!(f.contract.confirm(&id), STATUS_DELIVERED);
}

#[test]
fn dispute_after_challenge_window_is_rejected() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    f.env.ledger().set_timestamp(T0 + 601);
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    assert!(f.contract.try_dispute(&id, &ct).is_err());
    assert_eq!(f.contract.finalize(&id), STATUS_DELIVERED);
}

#[test]
fn invalid_quote_is_rejected() {
    let f = setup();
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    let (ph, ch, kh) = (
        sha(&f.env, PAYLOAD),
        sha_bytes(&f.env, &ct),
        sha(&f.env, &KEY),
    );
    let len = PAYLOAD.len() as u32;
    // zero amount
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &0, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    // deadline in past
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 - 1), &600).is_err());
    // deadline too far (>180 days)
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 181 * 24 * 3600), &600).is_err());
    // unknown schema
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &99, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    // empty / undersized payload can never be created
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &0, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &15, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    // oversized payload
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &4097, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    // challenge window out of bounds
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &59).is_err());
    assert!(f.contract.try_quote(&f.buyer, &f.seller, &f.token, &100, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &86_401).is_err());
    // buyer == seller
    assert!(f.contract.try_quote(&f.buyer, &f.buyer, &f.token, &100, &ph, &ch, &kh, &1, &len, &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600).is_err());
    assert_eq!(f.contract.count(), 0);
    assert_eq!(balance(&f, &f.buyer), 10_000);
}

#[test]
fn settled_escrow_cannot_settle_twice() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    f.contract.confirm(&id);
    assert!(f.contract.try_confirm(&id).is_err());
    assert!(f.contract.try_deliver(&id, &BytesN::from_array(&f.env, &KEY)).is_err());
    f.env.ledger().set_timestamp(T0 + 7200);
    assert!(f.contract.try_expire(&id).is_err());
    assert!(f.contract.try_finalize(&id).is_err());
    assert_eq!(balance(&f, &f.seller), 100);
}

#[test]
fn unauthorized_parties_are_rejected() {
    let f = setup();
    // No mocked auths: every party-gated call must fail.
    f.env.set_auths(&[]);
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    assert!(f.contract.try_quote(
        &f.buyer, &f.seller, &f.token, &100,
        &sha(&f.env, PAYLOAD), &sha_bytes(&f.env, &ct), &sha(&f.env, &KEY),
        &1, &(PAYLOAD.len() as u32), &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600,
    ).is_err());
    f.env.mock_all_auths();
    let id = create_honest(&f, T0 + 3600, 600);
    // double accept rejected
    assert!(f.contract.try_accept(&id).is_err());
    f.env.set_auths(&[]);
    assert!(f.contract.try_deliver(&id, &BytesN::from_array(&f.env, &KEY)).is_err());
    f.env.mock_all_auths();
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    f.env.set_auths(&[]);
    assert!(f.contract.try_confirm(&id).is_err());
    let ct2 = encrypt(&f.env, &KEY, PAYLOAD);
    assert!(f.contract.try_dispute(&id, &ct2).is_err());
    // Permissionless paths still work without auth after windows pass.
    f.env.ledger().set_timestamp(T0 + 601);
    assert_eq!(f.contract.finalize(&id), STATUS_DELIVERED);
}

#[test]
fn insufficient_token_balance_create_fails() {
    let f = setup();
    let ct = encrypt(&f.env, &KEY, PAYLOAD);
    let id = f.contract.quote(
        &f.buyer, &f.seller, &f.token, &999_999,
        &sha(&f.env, PAYLOAD), &sha_bytes(&f.env, &ct), &sha(&f.env, &KEY),
        &1, &(PAYLOAD.len() as u32), &nonce(&f.env), &req_nonce(&f.env), &(T0 + 3600), &600,
    );
    assert!(f.contract.try_accept(&id).is_err());
    assert_eq!(f.contract.get(&id).status, STATUS_QUOTED);
}

#[test]
fn ttl_extended_to_cover_deadline_plus_challenge() {
    let f = setup();
    // 30-day deadline: TTL must cover deadline + challenge + buffer.
    let id = create_honest(&f, T0 + 30 * 24 * 3600, 3600);
    let need_ledgers = ((30 * 24 * 3600 + 3600) / 5) as u32;
    f.env.as_contract(&f.contract_id, || {
        let escrow_ttl = f.env.storage().persistent().get_ttl(&DataKey::Escrow(id));
        let instance_ttl = f.env.storage().instance().get_ttl();
        assert!(escrow_ttl >= need_ledgers, "escrow ttl {escrow_ttl} < {need_ledgers}");
        assert!(instance_ttl >= need_ledgers, "instance ttl {instance_ttl} < {need_ledgers}");
    });
}

#[test]
fn bump_reextends_ttl_permissionlessly() {
    let f = setup();
    let id = create_honest(&f, T0 + 30 * 24 * 3600, 3600);
    // Advance 10 days of ledgers; TTL shrinks, bump restores coverage.
    let seq = f.env.ledger().sequence();
    f.env.ledger().set_sequence_number(seq + 172_800);
    f.env.ledger().set_timestamp(T0 + 10 * 24 * 3600);
    f.env.set_auths(&[]);
    let extend_to = f.contract.bump(&id);
    assert!(extend_to > 0);
    let need_ledgers = ((20 * 24 * 3600 + 3600) / 5) as u32;
    f.env.as_contract(&f.contract_id, || {
        assert!(f.env.storage().persistent().get_ttl(&DataKey::Escrow(id)) >= need_ledgers);
    });
}

#[test]
fn archived_escrow_auto_restores_and_settles() {
    // Protocol 23: archived entries auto-restore inside the settlement
    // transaction. Create, jump past TTL + deadline, expire must refund.
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    let ttl = f.env.as_contract(&f.contract_id, || {
        f.env.storage().persistent().get_ttl(&DataKey::Escrow(id))
    });
    let seq = f.env.ledger().sequence();
    f.env.ledger().set_sequence_number(seq + ttl + 1);
    f.env.ledger().set_timestamp(T0 + 3601);
    assert_eq!(f.contract.expire(&id), STATUS_EXPIRED);
    assert_eq!(balance(&f, &f.buyer), 10_000);
    // Settlement succeeded after archival: auto-restoration worked.
    assert_eq!(f.contract.get(&id).status, STATUS_EXPIRED);
}

#[test]
fn long_deadline_escrow_still_settles() {
    let f = setup();
    let id = create_honest(&f, T0 + 179 * 24 * 3600, 3600);
    f.env.ledger().set_timestamp(T0 + 178 * 24 * 3600);
    f.contract.bump(&id);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    assert_eq!(f.contract.confirm(&id), STATUS_DELIVERED);
    assert_eq!(balance(&f, &f.seller), 100);
}

#[test]
fn deliver_after_deadline_is_rejected() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    f.env.ledger().set_timestamp(T0 + 3601);
    assert!(f.contract.try_deliver(&id, &BytesN::from_array(&f.env, &KEY)).is_err());
    assert_eq!(f.contract.expire(&id), STATUS_EXPIRED);
}


#[test]
fn dispute_tampered_ciphertext_fails_aead_tag_and_refunds() {
    // Seller commits to a tampered sealed ciphertext: hash matches the
    // commitment, but the Poly1305 tag must fail in dispute.
    let f = setup();
    let mut ct = encrypt(&f.env, &KEY, PAYLOAD);
    let first = ct.get(0).unwrap() ^ 1;
    ct.set(0, first);
    let id = f.contract.quote(
        &f.buyer, &f.seller, &f.token, &100,
        &sha(&f.env, PAYLOAD),
        &sha_bytes(&f.env, &ct),
        &sha(&f.env, &KEY),
        &SCHEMA_JSON_OBJECT, &(PAYLOAD.len() as u32), &nonce(&f.env), &req_nonce(&f.env),
        &(T0 + 3600), &600,
    );
    f.contract.accept(&id);
    f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
    assert_eq!(f.contract.dispute(&id, &ct), STATUS_REFUNDED);
    assert_eq!(balance(&f, &f.buyer), 10_000);
    assert_eq!(balance(&f, &f.seller), 0);
}

#[test]
fn dispute_schema_invalid_payload_refunds() {
    // Hash commitment is honest, AEAD is honest, but the payload is
    // brace-shaped garbage / missing required fields: schema parser
    // must reject it in dispute.
    for bad in [
        &b"{symbol:XLM,price:0.42,source:demo-feed-123456}"[..],
        &b"{\"symbol\":\"XLM\",\"price\":\"0.42\"}"[..],
        &b"{\"symbol\":\"XLM\",\"price\":\"free\",\"source\":\"demo\"}"[..],
    ] {
        let f = setup();
        let ct = encrypt(&f.env, &KEY, bad);
        let id = f.contract.quote(
            &f.buyer, &f.seller, &f.token, &100,
            &sha(&f.env, bad),
            &sha_bytes(&f.env, &ct),
            &sha(&f.env, &KEY),
            &SCHEMA_JSON_OBJECT, &(bad.len() as u32), &nonce(&f.env), &req_nonce(&f.env),
            &(T0 + 3600), &600,
        );
        f.contract.accept(&id);
        f.contract.deliver(&id, &BytesN::from_array(&f.env, &KEY));
        assert_eq!(f.contract.dispute(&id, &ct), STATUS_REFUNDED);
        assert_eq!(balance(&f, &f.buyer), 10_000);
    }
}

#[test]
fn request_nonce_is_bound_on_chain_exactly() {
    let f = setup();
    let id = create_honest(&f, T0 + 3600, 600);
    assert_eq!(f.contract.get(&id).request_nonce, req_nonce(&f.env));
    assert_ne!(
        f.contract.get(&id).request_nonce,
        BytesN::from_array(&f.env, &[6u8; 16])
    );
}
