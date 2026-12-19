#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    Address, Bytes, Env,
};

struct Fixture {
    env: Env,
    contract: PayProofClient<'static>,
    token: Address,
    buyer: Address,
    seller: Address,
}

fn setup() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_700_000_000);
    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let token = sac.address();
    let buyer = Address::generate(&env);
    let seller = Address::generate(&env);
    StellarAssetClient::new(&env, &token).mint(&buyer, &1_000);
    let contract_id = env.register(PayProof, ());
    Fixture {
        contract: PayProofClient::new(&env, &contract_id),
        env,
        token,
        buyer,
        seller,
    }
}

fn hash_of(env: &Env, payload: &[u8]) -> BytesN<32> {
    env.crypto().sha256(&Bytes::from_slice(env, payload)).into()
}

fn balance(f: &Fixture, who: &Address) -> i128 {
    TokenClient::new(&f.env, &f.token).balance(who)
}

#[test]
fn delivered_releases_funds_to_seller() {
    let f = setup();
    let payload = b"{\"price\":42}";
    let id = f.contract.create(
        &f.buyer,
        &f.seller,
        &f.token,
        &100,
        &hash_of(&f.env, payload),
        &1_700_003_600,
    );
    assert_eq!(balance(&f, &f.buyer), 900);
    let status = f
        .contract
        .deliver(&id, &Bytes::from_slice(&f.env, payload));
    assert_eq!(status, STATUS_DELIVERED);
    assert_eq!(balance(&f, &f.seller), 100);
    assert_eq!(balance(&f, &f.buyer), 900);
    assert_eq!(f.contract.get(&id).status, STATUS_DELIVERED);
}

#[test]
fn wrong_payload_refunds_buyer() {
    let f = setup();
    let id = f.contract.create(
        &f.buyer,
        &f.seller,
        &f.token,
        &100,
        &hash_of(&f.env, b"promised-data"),
        &1_700_003_600,
    );
    let status = f
        .contract
        .deliver(&id, &Bytes::from_slice(&f.env, b"empty-garbage"));
    assert_eq!(status, STATUS_REFUNDED);
    assert_eq!(balance(&f, &f.buyer), 1_000);
    assert_eq!(balance(&f, &f.seller), 0);
    assert_eq!(f.contract.get(&id).status, STATUS_REFUNDED);
}

#[test]
fn expired_deadline_refunds_buyer() {
    let f = setup();
    let id = f.contract.create(
        &f.buyer,
        &f.seller,
        &f.token,
        &100,
        &hash_of(&f.env, b"never-arrives"),
        &1_700_003_600,
    );
    assert!(f.contract.try_expire(&id).is_err());
    f.env.ledger().set_timestamp(1_700_003_601);
    let status = f.contract.expire(&id);
    assert_eq!(status, STATUS_EXPIRED);
    assert_eq!(balance(&f, &f.buyer), 1_000);
    assert_eq!(f.contract.get(&id).status, STATUS_EXPIRED);
}

#[test]
fn settled_escrow_cannot_settle_twice() {
    let f = setup();
    let payload = b"data";
    let id = f.contract.create(
        &f.buyer,
        &f.seller,
        &f.token,
        &100,
        &hash_of(&f.env, payload),
        &1_700_003_600,
    );
    f.contract.deliver(&id, &Bytes::from_slice(&f.env, payload));
    assert!(f
        .contract
        .try_deliver(&id, &Bytes::from_slice(&f.env, payload))
        .is_err());
    f.env.ledger().set_timestamp(1_700_003_601);
    assert!(f.contract.try_expire(&id).is_err());
    assert_eq!(balance(&f, &f.seller), 100);
}

#[test]
fn invalid_create_is_rejected() {
    let f = setup();
    let h = hash_of(&f.env, b"x");
    assert!(f
        .contract
        .try_create(&f.buyer, &f.seller, &f.token, &0, &h, &1_700_003_600)
        .is_err());
    assert!(f
        .contract
        .try_create(&f.buyer, &f.seller, &f.token, &100, &h, &1_699_999_999)
        .is_err());
    assert_eq!(f.contract.count(), 0);
    assert_eq!(balance(&f, &f.buyer), 1_000);
}
