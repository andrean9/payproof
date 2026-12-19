#![no_std]
//! PayProof — hash-commitment escrow for agent payments on Stellar.
//!
//! Honest framing: this contract does NOT judge data quality. It enforces
//! a commitment both parties signed before funds moved:
//!
//! 1. The seller agent encrypts the payload off-chain with
//!    ChaCha20-Poly1305 AEAD (RFC 8439) and sends only the sealed
//!    ciphertext (ciphertext || 16-byte tag) to the buyer agent.
//!    Plaintext never touches the chain.
//! 2. `create` locks funds against three commitments both buyer and
//!    seller authorize: SHA-256(plaintext), SHA-256(ciphertext), and
//!    SHA-256(key), plus an agreed schema id and exact payload length.
//!    Empty or out-of-schema payloads cannot be created, so they can
//!    never settle as DELIVERED.
//! 3. `deliver` reveals the key on-chain. The key alone is useless to
//!    anyone who does not already hold the ciphertext, so the payload
//!    stays private. Wrong key: immediate REFUNDED.
//! 4. During the challenge window the buyer decrypts off-chain and
//!    either `confirm`s (DELIVERED), stays silent (`finalize` after the
//!    window releases funds), or `dispute`s with the ciphertext. A
//!    dispute is decided by the contract itself: it checks the
//!    ciphertext hash, AEAD-decrypts with the revealed key (a tampered
//!    ciphertext fails the Poly1305 tag), and verifies the plaintext
//!    hash and the full payload schema (valid JSON + required sane
//!    fields for schema 1). Fraud refunds the buyer; a false
//!    dispute releases funds to the seller immediately. Disputing trades
//!    payload privacy for a refund — only the buyer can choose that.
//! 5. Silence past the deadline: anyone triggers EXPIRED refund.
//!
//! Storage TTL: every entry point extends the escrow record and the
//! contract instance to cover deadline + challenge window + buffer
//! (capped at the network maximum), and `bump` lets anyone re-extend a
//! long-lived escrow permissionlessly. If an entry still archives,
//! protocol 23 automatic restoration restores it in the settlement
//! transaction itself; both paths are covered by tests.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env,
};

pub const STATUS_PENDING: u32 = 0;
pub const STATUS_DELIVERED: u32 = 1;
pub const STATUS_REFUNDED: u32 = 2;
pub const STATUS_EXPIRED: u32 = 3;
pub const STATUS_KEY_REVEALED: u32 = 4;
pub const STATUS_QUOTED: u32 = 5;

/// Schema 1: JSON price report, 16..=4096 bytes; dispute validation
/// parses the JSON fully and requires sane symbol/price/source.
pub const SCHEMA_JSON_OBJECT: u32 = 1;
/// Schema 2: UTF-8 text report, 32..=4096 bytes, no NUL bytes.
pub const SCHEMA_TEXT_REPORT: u32 = 2;

const MAX_PAYLOAD_LEN: u32 = 4096;
const MAX_DEADLINE_SECS: u64 = 180 * 24 * 3600;
const MIN_CHALLENGE_SECS: u64 = 60;
const MAX_CHALLENGE_SECS: u64 = 24 * 3600;
/// Ledgers are ~5s; buffer past the last settlement moment.
const TTL_BUFFER_LEDGERS: u32 = 17_280; // ~1 day

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    EscrowNotFound = 1,
    AlreadySettled = 2,
    InvalidAmount = 3,
    DeadlineInPast = 4,
    DeadlineNotReached = 5,
    DeadlinePassed = 6,
    InvalidSchema = 7,
    InvalidPayloadLen = 8,
    InvalidChallenge = 9,
    SameParty = 10,
    NotKeyRevealed = 11,
    ChallengeClosed = 12,
    ChallengeOpen = 13,
    CiphertextMismatch = 14,
    DeadlineTooFar = 15,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub buyer: Address,
    pub seller: Address,
    pub token: Address,
    pub amount: i128,
    pub payload_hash: BytesN<32>,
    pub ciphertext_hash: BytesN<32>,
    pub key_hash: BytesN<32>,
    pub schema_id: u32,
    pub payload_len: u32,
    pub nonce: BytesN<12>,
    /// One-time x402 challenge nonce bound on-chain at quote time:
    /// a payment proof for another challenge cannot match this escrow.
    pub request_nonce: BytesN<16>,
    pub deadline: u64,
    pub challenge_secs: u64,
    pub revealed_key: Option<BytesN<32>>,
    pub reveal_deadline: u64,
    pub status: u32,
}

#[contractevent]
pub struct Created { #[topic] pub id: u64, pub amount: i128 }
#[contractevent]
pub struct KeyRevealed { #[topic] pub id: u64 }
#[contractevent]
pub struct Delivered { #[topic] pub id: u64, pub amount: i128 }
#[contractevent]
pub struct Refunded { #[topic] pub id: u64, pub amount: i128 }
#[contractevent]
pub struct Expired { #[topic] pub id: u64, pub amount: i128 }

#[contracttype]
pub enum DataKey {
    Counter,
    Escrow(u64),
}

#[contract]
pub struct PayProof;

#[contractimpl]
impl PayProof {
    /// Seller agent publishes signed quote terms: hashes, schema,
    /// payload length, price, deadline, challenge window. No funds
    /// move yet; the buyer accepts with `accept`.
    #[allow(clippy::too_many_arguments)]
    pub fn quote(
        env: Env,
        buyer: Address,
        seller: Address,
        token: Address,
        amount: i128,
        payload_hash: BytesN<32>,
        ciphertext_hash: BytesN<32>,
        key_hash: BytesN<32>,
        schema_id: u32,
        payload_len: u32,
        nonce: BytesN<12>,
        request_nonce: BytesN<16>,
        deadline: u64,
        challenge_secs: u64,
    ) -> Result<u64, Error> {
        seller.require_auth();
        if buyer == seller {
            return Err(Error::SameParty);
        }
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        let now = env.ledger().timestamp();
        if deadline <= now {
            return Err(Error::DeadlineInPast);
        }
        if deadline - now > MAX_DEADLINE_SECS {
            return Err(Error::DeadlineTooFar);
        }
        if !(MIN_CHALLENGE_SECS..=MAX_CHALLENGE_SECS).contains(&challenge_secs) {
            return Err(Error::InvalidChallenge);
        }
        Self::check_schema_len(schema_id, payload_len)?;

        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::Counter)
            .unwrap_or(0u64)
            + 1;
        env.storage().instance().set(&DataKey::Counter, &id);
        let escrow = Escrow {
            buyer,
            seller,
            token,
            amount,
            payload_hash,
            ciphertext_hash,
            key_hash,
            schema_id,
            payload_len,
            nonce,
            request_nonce,
            deadline,
            challenge_secs,
            revealed_key: None,
            reveal_deadline: 0,
            status: STATUS_QUOTED,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Self::extend_ttls(&env, id, &escrow);
        Created { id, amount: escrow.amount }.publish(&env);
        Ok(id)
    }

    /// Buyer agent accepts a quote: funds lock into escrow under the
    /// exact terms the seller signed. Returns the escrow id.
    pub fn accept(env: Env, id: u64) -> Result<u64, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_QUOTED {
            return Err(Error::AlreadySettled);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::DeadlinePassed);
        }
        escrow.buyer.require_auth();
        token::Client::new(&env, &escrow.token).transfer(
            &escrow.buyer,
            &env.current_contract_address(),
            &escrow.amount,
        );
        escrow.status = STATUS_PENDING;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Self::extend_ttls(&env, id, &escrow);
        Ok(id)
    }

    /// Seller reveals the decryption key. Correct key opens the
    /// challenge window (KEY_REVEALED); wrong key refunds immediately.
    pub fn deliver(env: Env, id: u64, key: BytesN<32>) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_PENDING {
            return Err(Error::AlreadySettled);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::DeadlinePassed);
        }
        escrow.seller.require_auth();
        Self::extend_ttls(&env, id, &escrow);

        let key_bytes = Bytes::from_array(&env, &key.to_array());
        let actual: BytesN<32> = env.crypto().sha256(&key_bytes).into();
        if actual == escrow.key_hash {
            escrow.revealed_key = Some(key);
            escrow.reveal_deadline =
                env.ledger().timestamp() + escrow.challenge_secs;
            escrow.status = STATUS_KEY_REVEALED;
            KeyRevealed { id }.publish(&env);
        } else {
            Self::pay(&env, &escrow, &escrow.buyer.clone());
            escrow.status = STATUS_REFUNDED;
            Refunded { id, amount: escrow.amount }.publish(&env);
        }
        let status = escrow.status;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Self::extend_ttls(&env, id, &escrow);
        Ok(status)
    }

    /// Buyer decrypted off-chain and accepts: release funds now.
    pub fn confirm(env: Env, id: u64) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_KEY_REVEALED {
            return Err(Error::NotKeyRevealed);
        }
        escrow.buyer.require_auth();
        Self::settle_delivered(&env, id, &mut escrow);
        Ok(STATUS_DELIVERED)
    }

    /// Challenge window passed in silence: anyone releases funds.
    pub fn finalize(env: Env, id: u64) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_KEY_REVEALED {
            return Err(Error::NotKeyRevealed);
        }
        if env.ledger().timestamp() <= escrow.reveal_deadline {
            return Err(Error::ChallengeOpen);
        }
        Self::settle_delivered(&env, id, &mut escrow);
        Ok(STATUS_DELIVERED)
    }

    /// Buyer claims the decrypted payload breaks the commitment. The
    /// contract verifies the ciphertext hash, decrypts with the
    /// revealed key, and checks plaintext hash + schema shape itself.
    /// Fraud: REFUNDED. Honest payload: DELIVERED immediately.
    pub fn dispute(env: Env, id: u64, ciphertext: Bytes) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_KEY_REVEALED {
            return Err(Error::NotKeyRevealed);
        }
        if env.ledger().timestamp() > escrow.reveal_deadline {
            return Err(Error::ChallengeClosed);
        }
        escrow.buyer.require_auth();
        Self::extend_ttls(&env, id, &escrow);

        if ciphertext.len() != escrow.payload_len + aead::TAG_LEN as u32 {
            return Err(Error::InvalidPayloadLen);
        }
        let ct_hash: BytesN<32> = env.crypto().sha256(&ciphertext).into();
        if ct_hash != escrow.ciphertext_hash {
            return Err(Error::CiphertextMismatch);
        }
        let key = escrow.revealed_key.clone().unwrap();
        let mut sealed = [0u8; aead::MAX_PLAIN + aead::TAG_LEN];
        ciphertext.copy_into_slice(&mut sealed[..ciphertext.len() as usize]);
        let decrypted = aead::decrypt(
            &key.to_array(),
            &escrow.nonce.to_array(),
            &sealed[..ciphertext.len() as usize],
        );
        let honest = match decrypted {
            Some((plain, n)) => {
                n as u32 == escrow.payload_len
                    && {
                        let plain_bytes =
                            Bytes::from_slice(&env, &plain[..n]);
                        let plain_hash: BytesN<32> =
                            env.crypto().sha256(&plain_bytes).into();
                        plain_hash == escrow.payload_hash
                    }
                    && Self::check_schema(escrow.schema_id, &plain[..n])
            }
            None => false, // Poly1305 tag failure: tampered ciphertext
        };
        if honest {
            Self::settle_delivered(&env, id, &mut escrow);
            Ok(STATUS_DELIVERED)
        } else {
            Self::pay(&env, &escrow, &escrow.buyer.clone());
            escrow.status = STATUS_REFUNDED;
            Refunded { id, amount: escrow.amount }.publish(&env);
            env.storage()
                .persistent()
                .set(&DataKey::Escrow(id), &escrow);
            Self::extend_ttls(&env, id, &escrow);
            Ok(STATUS_REFUNDED)
        }
    }

    /// After the deadline with no key revealed, anyone triggers the
    /// EXPIRED refund to the buyer.
    pub fn expire(env: Env, id: u64) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_PENDING {
            return Err(Error::AlreadySettled);
        }
        if env.ledger().timestamp() <= escrow.deadline {
            return Err(Error::DeadlineNotReached);
        }
        Self::pay(&env, &escrow, &escrow.buyer.clone());
        escrow.status = STATUS_EXPIRED;
        Expired { id, amount: escrow.amount }.publish(&env);
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Self::extend_ttls(&env, id, &escrow);
        Ok(STATUS_EXPIRED)
    }

    /// Permissionless TTL maintenance for long-lived escrows: extends
    /// the escrow record and contract instance to cover the last
    /// possible settlement moment plus buffer, capped at network max.
    pub fn bump(env: Env, id: u64) -> Result<u32, Error> {
        let escrow = Self::load(&env, id)?;
        Ok(Self::extend_ttls(&env, id, &escrow))
    }

    /// Read one escrow record (the on-chain receipt).
    pub fn get(env: Env, id: u64) -> Result<Escrow, Error> {
        Self::load(&env, id)
    }

    /// Number of escrows ever created.
    pub fn count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::Counter)
            .unwrap_or(0u64)
    }

    fn load(env: &Env, id: u64) -> Result<Escrow, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Escrow(id))
            .ok_or(Error::EscrowNotFound)
    }

    fn pay(env: &Env, escrow: &Escrow, to: &Address) {
        token::Client::new(env, &escrow.token).transfer(
            &env.current_contract_address(),
            to,
            &escrow.amount,
        );
    }

    fn settle_delivered(env: &Env, id: u64, escrow: &mut Escrow) {
        Self::pay(env, escrow, &escrow.seller.clone());
        escrow.status = STATUS_DELIVERED;
        Delivered { id, amount: escrow.amount }.publish(env);
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), escrow);
        Self::extend_ttls(env, id, escrow);
    }

    /// Extend instance + escrow TTLs to cover deadline + challenge
    /// window + buffer. Returns the extend_to ledger count applied.
    fn extend_ttls(env: &Env, id: u64, escrow: &Escrow) -> u32 {
        let now = env.ledger().timestamp();
        let settle_by = escrow
            .deadline
            .max(escrow.reveal_deadline)
            .saturating_add(escrow.challenge_secs);
        let secs_left = settle_by.saturating_sub(now);
        // ~5s per ledger; round up, add buffer, cap at network max.
        let want = (secs_left / 5 + 2) as u32;
        let extend_to = want
            .saturating_add(TTL_BUFFER_LEDGERS)
            .min(env.storage().max_ttl());
        env.storage().instance().extend_ttl(extend_to, extend_to);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::Escrow(id), extend_to, extend_to);
        extend_to
    }

    fn check_schema_len(schema_id: u32, len: u32) -> Result<(), Error> {
        let (min, max) = match schema_id {
            SCHEMA_JSON_OBJECT => (16, MAX_PAYLOAD_LEN),
            SCHEMA_TEXT_REPORT => (32, MAX_PAYLOAD_LEN),
            _ => return Err(Error::InvalidSchema),
        };
        if len < min || len > max {
            return Err(Error::InvalidPayloadLen);
        }
        Ok(())
    }

    fn check_schema(schema_id: u32, plain: &[u8]) -> bool {
        match schema_id {
            SCHEMA_JSON_OBJECT => schema::valid_json_price_report(plain),
            SCHEMA_TEXT_REPORT => schema::valid_text_report(plain),
            _ => false,
        }
    }
}

mod aead;
mod schema;
mod test;
