//! Borsh mirrors of the nearcore structures the contract hashes or receives. Field order and
//! enum tags are exactly nearcore's: the bytes of these types are what mainnet signs and hashes.

use near_sdk::near;

pub type CryptoHash = [u8; 32];

/// Length of an ML-DSA-65 public key.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;

/// `BlockHeaderInnerLite` of a pre-SPICE block header.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerLite {
    pub height: u64,
    pub epoch_id: CryptoHash,
    pub next_epoch_id: CryptoHash,
    /// Merkle root over the `prev_state_root` of the block's chunks, one leaf per shard.
    pub prev_state_root: CryptoHash,
    pub prev_outcome_root: CryptoHash,
    /// Nanoseconds since the Unix epoch.
    pub timestamp: u64,
    pub next_bp_hash: CryptoHash,
    /// Merkle root over the hashes of all blocks before this one.
    pub block_merkle_root: CryptoHash,
}

/// nearcore `PublicKey`: a one-byte tag, then the raw key.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    Secp256k1([u8; 64]),
    MlDsa65(Box<[u8; ML_DSA_65_PUBLIC_KEY_LENGTH]>),
}

/// nearcore `ValidatorStake`, versioned as it is hashed into `next_bp_hash`.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatorStake {
    V1(ValidatorStakeV1),
}

#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorStakeV1 {
    pub account_id: String,
    pub public_key: PublicKey,
    pub stake: u128,
}

/// A light client block (NEP-25) of mainnet.
///
/// `approvals_after_next` is aligned with the block producers of the block's epoch. An entry
/// may be left out (`None`) even where mainnet holds a signature: the contract counts only
/// the stake of the signatures it is given, and needs more than 2/3 of the epoch's stake.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientBlock {
    pub prev_block_hash: CryptoHash,
    pub next_block_inner_hash: CryptoHash,
    pub inner_lite: InnerLite,
    pub inner_rest_hash: CryptoHash,
    pub next_bps: Option<Vec<ValidatorStake>>,
    pub approvals_after_next: Vec<Option<[u8; 64]>>,
}

/// The parts of a block header that its hash is computed from.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeaderLite {
    pub prev_block_hash: CryptoHash,
    pub inner_rest_hash: CryptoHash,
    pub inner_lite: InnerLite,
}

#[near(serializers = [borsh])]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
}

#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePathItem {
    pub hash: CryptoHash,
    pub direction: Direction,
}

/// Everything `prove_access_key` checks, from a mainnet block signed by its validators down to
/// the access key in the trie.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessKeyProof {
    /// A final mainnet block in the light client's current or next epoch.
    pub head: LightClientBlock,
    /// The block whose state holds the key: `head` itself, or a block before it.
    pub block: BlockHeaderLite,
    /// Path from `block`'s hash to `head.inner_lite.block_merkle_root`; empty when `block` is
    /// `head`.
    pub block_proof: Vec<MerklePathItem>,
    /// State root of the shard that holds `account_id`.
    pub state_root: CryptoHash,
    /// Path from `sha256(state_root)` to `block.inner_lite.prev_state_root`.
    pub state_root_proof: Vec<MerklePathItem>,
    /// Trie nodes and the value on the path from `state_root` to the access key.
    pub nodes: Vec<Vec<u8>>,
    pub account_id: String,
    pub public_key: PublicKey,
}
