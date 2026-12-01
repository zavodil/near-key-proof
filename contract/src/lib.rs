//! A light client of NEAR mainnet that proves an access key belongs to a mainnet account.
//!
//! The contract follows mainnet's block producer sets epoch by epoch (NEP-25), starting from a
//! checkpoint given at deployment. Anyone may submit blocks: each is accepted only with
//! signatures of more than 2/3 of the stake of its epoch's block producers. `prove_access_key`
//! takes a fresh mainnet block and a state proof under it, and answers which full access key
//! the account holds on mainnet now.

pub mod crypto;
#[cfg(feature = "rpc-json")]
pub mod rpc_json;
pub mod trie;
pub mod types;

use crate::crypto::{block_hash, block_producers_hash, combine_hash, endorsement_message, merkle_root, sha256};
use crate::types::{AccessKeyProof, CryptoHash, LightClientBlock, PublicKey, ValidatorStake};
use near_sdk::json_types::{U128, U64};
use near_sdk::store::LookupMap;
use near_sdk::{env, near, require, AccountId, BorshStorageKey, PanicOnDefault};

/// Trie column of access keys, which is also the separator between account and key.
const ACCESS_KEY_COLUMN: u8 = 2;
/// Borsh tag of `AccessKeyPermission::FullAccess`.
const FULL_ACCESS: u8 = 1;

#[near(serializers = [borsh])]
#[derive(BorshStorageKey)]
enum StorageKey {
    BlockProducers,
}

/// A block producer as the contract checks its approvals.
#[near(serializers = [borsh])]
#[derive(Clone, Debug)]
pub struct BlockProducer {
    /// `None` for a key the contract cannot verify a signature of; such a producer's stake
    /// counts towards the total and never towards the approvals.
    pub ed25519_key: Option<[u8; 32]>,
    pub stake: u128,
}

/// The latest mainnet block the contract has accepted.
#[near(serializers = [borsh])]
#[derive(Clone, Debug)]
pub struct Head {
    pub hash: CryptoHash,
    pub height: u64,
    pub epoch_id: CryptoHash,
    pub next_epoch_id: CryptoHash,
    pub timestamp_ns: u64,
}

#[near(serializers = [json])]
pub struct HeadView {
    pub hash: String,
    pub height: u64,
    pub epoch_id: String,
    pub next_epoch_id: String,
    pub timestamp_ns: U64,
}

#[near(serializers = [json])]
pub struct BlockProducerView {
    /// `ed25519:<base58>`, or `None` for a key whose signatures the contract does not verify.
    pub public_key: Option<String>,
    pub stake: U128,
}

/// A full access key that the account holds in mainnet state at `block_height`.
#[near(serializers = [json])]
#[derive(Debug)]
pub struct ProvenAccessKey {
    pub account_id: AccountId,
    pub public_key: String,
    pub nonce: U64,
    pub block_hash: String,
    pub block_height: u64,
    pub block_timestamp_ns: U64,
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct Contract {
    head: Head,
    /// Block producers of the head's epoch and, once known, of the next epoch.
    block_producers: LookupMap<CryptoHash, Vec<BlockProducer>>,
    /// How old, by mainnet's clock against this chain's, a block may be to prove a key.
    freshness_window_ns: u64,
}

fn base58(hash: &CryptoHash) -> String {
    bs58::encode(hash).into_string()
}

fn public_key_string(public_key: &PublicKey) -> String {
    match public_key {
        PublicKey::Ed25519(key) => format!("ed25519:{}", bs58::encode(key).into_string()),
        PublicKey::Secp256k1(key) => format!("secp256k1:{}", bs58::encode(key).into_string()),
        PublicKey::MlDsa65(key) => format!("mldsa65:{}", bs58::encode(key.as_slice()).into_string()),
    }
}

fn to_block_producers(stakes: &[ValidatorStake]) -> Vec<BlockProducer> {
    stakes
        .iter()
        .map(|ValidatorStake::V1(stake)| BlockProducer {
            ed25519_key: match &stake.public_key {
                PublicKey::Ed25519(key) => Some(*key),
                PublicKey::Secp256k1(_) | PublicKey::MlDsa65(_) => None,
            },
            stake: stake.stake,
        })
        .collect()
}

/// Checks that more than 2/3 of `block_producers`' stake endorsed the block after `block`, and
/// returns `block`'s hash.
fn check_approvals(block: &LightClientBlock, block_producers: &[BlockProducer]) -> CryptoHash {
    let hash = block_hash(&block.prev_block_hash, &block.inner_rest_hash, &block.inner_lite);
    let next_block_hash = combine_hash(&block.next_block_inner_hash, &hash);
    let message = endorsement_message(&next_block_hash, block.inner_lite.height);
    require!(
        block.approvals_after_next.len() == block_producers.len(),
        "approvals do not match the block producers of the block's epoch"
    );
    let mut total_stake: u128 = 0;
    let mut approved_stake: u128 = 0;
    for (approval, producer) in block.approvals_after_next.iter().zip(block_producers) {
        total_stake += producer.stake;
        let Some(signature) = approval else { continue };
        let key = producer
            .ed25519_key
            .unwrap_or_else(|| env::panic_str("approval of a block producer whose key is not ed25519"));
        require!(env::ed25519_verify(signature, message.as_slice(), &key), "approval signature is invalid");
        approved_stake += producer.stake;
    }
    require!(approved_stake * 3 > total_stake * 2, "approvals hold 2/3 of the stake or less");
    hash
}

#[near]
impl Contract {
    /// Starts from `checkpoint`, a mainnet light client block whose epoch has `block_producers`
    /// (ordered as mainnet orders them). Both are trusted as given; the approvals of `checkpoint`
    /// are checked against `block_producers`, and its `next_bps` against its `next_bp_hash`.
    #[init]
    pub fn new(
        #[serializer(borsh)] checkpoint: LightClientBlock,
        #[serializer(borsh)] block_producers: Vec<ValidatorStake>,
        #[serializer(borsh)] freshness_window_ns: u64,
    ) -> Self {
        let mut contract = Self {
            head: Head {
                hash: [0; 32],
                height: 0,
                epoch_id: checkpoint.inner_lite.epoch_id,
                next_epoch_id: checkpoint.inner_lite.next_epoch_id,
                timestamp_ns: 0,
            },
            block_producers: LookupMap::new(StorageKey::BlockProducers),
            freshness_window_ns,
        };
        contract
            .block_producers
            .insert(checkpoint.inner_lite.epoch_id, to_block_producers(&block_producers));
        contract.accept(&checkpoint);
        let next_bps = checkpoint
            .next_bps
            .as_ref()
            .unwrap_or_else(|| env::panic_str("checkpoint carries no next block producers"));
        require!(
            block_producers_hash(next_bps) == checkpoint.inner_lite.next_bp_hash,
            "next block producers do not match the block's next_bp_hash"
        );
        contract
            .block_producers
            .insert(checkpoint.inner_lite.next_epoch_id, to_block_producers(next_bps));
        contract
    }

    /// Moves the head to `block`, a mainnet block after it in the head's epoch or the next one.
    pub fn submit_block(&mut self, #[serializer(borsh)] block: LightClientBlock) -> HeadView {
        require!(block.inner_lite.height > self.head.height, "block is not after the head");
        self.accept(&block);
        self.get_head()
    }

    /// Proves that `proof.account_id` holds `proof.public_key` as a full access key on mainnet, in
    /// the state of a block at most `freshness_window_ns` old. `proof.head` is checked like a
    /// submitted block and becomes the head when it is after it.
    pub fn prove_access_key(&mut self, #[serializer(borsh)] proof: AccessKeyProof) -> ProvenAccessKey {
        let account_id: AccountId = proof
            .account_id
            .parse()
            .unwrap_or_else(|_| env::panic_str("account_id is not a valid account id"));
        let head_hash = self.accept(&proof.head);

        let block_hash = proof.block.hash();
        if block_hash == head_hash {
            require!(proof.block_proof.is_empty(), "block proof of the head itself is not empty");
        } else {
            require!(
                merkle_root(&proof.block_proof, block_hash) == proof.head.inner_lite.block_merkle_root,
                "block is not in the head's block merkle tree"
            );
        }

        let age = env::block_timestamp().saturating_sub(proof.block.inner_lite.timestamp);
        require!(age <= self.freshness_window_ns, "block is older than the freshness window");

        require!(
            merkle_root(&proof.state_root_proof, sha256(&proof.state_root))
                == proof.block.inner_lite.prev_state_root,
            "state root is not committed by the block"
        );

        let public_key = match &proof.public_key {
            PublicKey::Ed25519(_) | PublicKey::Secp256k1(_) => {
                borsh::to_vec(&proof.public_key).expect("borsh of a public key")
            }
            PublicKey::MlDsa65(_) => env::panic_str("ML-DSA-65 access keys are not supported"),
        };
        let mut key = Vec::with_capacity(2 + proof.account_id.len() + public_key.len());
        key.push(ACCESS_KEY_COLUMN);
        key.extend_from_slice(proof.account_id.as_bytes());
        key.push(ACCESS_KEY_COLUMN);
        key.extend_from_slice(&public_key);

        let value = trie::lookup(&proof.state_root, &key, &proof.nodes)
            .unwrap_or_else(|error| env::panic_str(error))
            .unwrap_or_else(|| env::panic_str("the account holds no such access key"));
        // `AccessKey`: nonce as u64, then the permission; `FullAccess` carries no data.
        require!(
            value.len() == 9 && value[8] == FULL_ACCESS,
            "the access key is not a full access key"
        );
        let nonce = u64::from_le_bytes(value[..8].try_into().unwrap());

        ProvenAccessKey {
            account_id,
            public_key: public_key_string(&proof.public_key),
            nonce: U64(nonce),
            block_hash: base58(&block_hash),
            block_height: proof.block.inner_lite.height,
            block_timestamp_ns: U64(proof.block.inner_lite.timestamp),
        }
    }

    pub fn get_head(&self) -> HeadView {
        HeadView {
            hash: base58(&self.head.hash),
            height: self.head.height,
            epoch_id: base58(&self.head.epoch_id),
            next_epoch_id: base58(&self.head.next_epoch_id),
            timestamp_ns: U64(self.head.timestamp_ns),
        }
    }

    /// Block producers of epoch `epoch_id` (base58), in mainnet's order, while the contract
    /// holds them: for the head's epoch and the next one.
    pub fn get_block_producers(&self, epoch_id: String) -> Option<Vec<BlockProducerView>> {
        let epoch_id: CryptoHash = bs58::decode(&epoch_id)
            .into_vec()
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or_else(|| env::panic_str("epoch_id is not a base58 hash"));
        self.block_producers.get(&epoch_id).map(|producers| {
            producers
                .iter()
                .map(|producer| BlockProducerView {
                    public_key: producer
                        .ed25519_key
                        .map(|key| public_key_string(&PublicKey::Ed25519(key))),
                    stake: U128(producer.stake),
                })
                .collect()
        })
    }

    pub fn get_freshness_window_ns(&self) -> U64 {
        U64(self.freshness_window_ns)
    }
}

impl Contract {
    /// Checks `block` against the block producers of its epoch, which is the head's epoch or the
    /// next one, and returns its hash. A block in the next epoch must carry the block producers of
    /// the epoch after it; a block after the head becomes the head.
    fn accept(&mut self, block: &LightClientBlock) -> CryptoHash {
        let epoch_id = block.inner_lite.epoch_id;
        let enters_next_epoch = if epoch_id == self.head.epoch_id {
            false
        } else if epoch_id == self.head.next_epoch_id {
            true
        } else {
            env::panic_str("block is not in the head's epoch or the next one")
        };
        let block_producers = self
            .block_producers
            .get(&epoch_id)
            .unwrap_or_else(|| env::panic_str("block producers of the block's epoch are not known"));
        let hash = check_approvals(block, block_producers);

        if enters_next_epoch {
            let next_bps = block
                .next_bps
                .as_ref()
                .unwrap_or_else(|| env::panic_str("block entering a new epoch carries no next block producers"));
            require!(
                block_producers_hash(next_bps) == block.inner_lite.next_bp_hash,
                "next block producers do not match the block's next_bp_hash"
            );
            self.block_producers.remove(&self.head.epoch_id);
            self.block_producers
                .insert(block.inner_lite.next_epoch_id, to_block_producers(next_bps));
        }
        if block.inner_lite.height > self.head.height {
            self.head = Head {
                hash,
                height: block.inner_lite.height,
                epoch_id,
                next_epoch_id: block.inner_lite.next_epoch_id,
                timestamp_ns: block.inner_lite.timestamp,
            };
        }
        hash
    }
}
