#![no_std]
//! PayProof — delivery-verified escrow for agent payments on Stellar.
//!
//! A buyer agent locks funds together with the SHA-256 hash of the data
//! payload it was promised and a deadline. Exactly one of three
//! deterministic verdicts settles every escrow, with no trusted middleman:
//!
//! - `DELIVERED` — the seller submits a payload whose hash matches;
//!   funds are released to the seller.
//! - `REFUNDED` — the seller submits a payload whose hash does not match;
//!   funds return to the buyer immediately.
//! - `EXPIRED` — the deadline passes with no delivery; anyone can trigger
//!   the refund to the buyer.
//!
//! Every verdict is written to contract storage and emitted as an event,
//! so any third party can audit the outcome on-chain.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env,
};

pub const STATUS_PENDING: u32 = 0;
pub const STATUS_DELIVERED: u32 = 1;
pub const STATUS_REFUNDED: u32 = 2;
pub const STATUS_EXPIRED: u32 = 3;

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
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub buyer: Address,
    pub seller: Address,
    pub token: Address,
    pub amount: i128,
    pub payload_hash: BytesN<32>,
    pub deadline: u64,
    pub status: u32,
}

#[contractevent]
pub struct Created { #[topic] pub id: u64, pub amount: i128 }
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
    /// Lock `amount` of `token` from `buyer` against the promised
    /// `payload_hash` (SHA-256 of the data payload) until `deadline`
    /// (unix seconds). Returns the escrow id.
    pub fn create(
        env: Env,
        buyer: Address,
        seller: Address,
        token: Address,
        amount: i128,
        payload_hash: BytesN<32>,
        deadline: u64,
    ) -> Result<u64, Error> {
        buyer.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if deadline <= env.ledger().timestamp() {
            return Err(Error::DeadlineInPast);
        }
        let client = token::Client::new(&env, &token);
        client.transfer(&buyer, &env.current_contract_address(), &amount);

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
            deadline,
            status: STATUS_PENDING,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Created { id, amount: escrow.amount }.publish(&env);
        Ok(id)
    }

    /// Seller delivers the payload. Hash match releases funds to the
    /// seller (`DELIVERED`); mismatch refunds the buyer (`REFUNDED`).
    /// Returns the final status code.
    pub fn deliver(env: Env, id: u64, payload: Bytes) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_PENDING {
            return Err(Error::AlreadySettled);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::DeadlinePassed);
        }
        escrow.seller.require_auth();

        let actual: BytesN<32> = env.crypto().sha256(&payload).into();
        let client = token::Client::new(&env, &escrow.token);
        if actual == escrow.payload_hash {
            client.transfer(
                &env.current_contract_address(),
                &escrow.seller,
                &escrow.amount,
            );
            escrow.status = STATUS_DELIVERED;
            Delivered { id, amount: escrow.amount }.publish(&env);
        } else {
            client.transfer(
                &env.current_contract_address(),
                &escrow.buyer,
                &escrow.amount,
            );
            escrow.status = STATUS_REFUNDED;
            Refunded { id, amount: escrow.amount }.publish(&env);
        }
        let status = escrow.status;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Ok(status)
    }

    /// After the deadline, anyone can settle a pending escrow as
    /// `EXPIRED`; funds return to the buyer.
    pub fn expire(env: Env, id: u64) -> Result<u32, Error> {
        let mut escrow = Self::load(&env, id)?;
        if escrow.status != STATUS_PENDING {
            return Err(Error::AlreadySettled);
        }
        if env.ledger().timestamp() <= escrow.deadline {
            return Err(Error::DeadlineNotReached);
        }
        let client = token::Client::new(&env, &escrow.token);
        client.transfer(
            &env.current_contract_address(),
            &escrow.buyer,
            &escrow.amount,
        );
        escrow.status = STATUS_EXPIRED;
        Expired { id, amount: escrow.amount }.publish(&env);
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(id), &escrow);
        Ok(STATUS_EXPIRED)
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
}

mod test;
