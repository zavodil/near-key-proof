//! Hashing exactly as nearcore does it, over the types in [`crate::types`].

use crate::types::{BlockHeaderLite, CryptoHash, Direction, InnerLite, MerklePathItem, ValidatorStake};

#[cfg(target_arch = "wasm32")]
pub fn sha256(bytes: &[u8]) -> CryptoHash {
    near_sdk::env::sha256_array(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sha256(bytes: &[u8]) -> CryptoHash {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// `combine_hash`: sha256 over the two hashes concatenated.
pub fn combine_hash(left: &CryptoHash, right: &CryptoHash) -> CryptoHash {
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(left);
    bytes[32..].copy_from_slice(right);
    sha256(&bytes)
}

/// Hash of a block: `combine(combine(sha256(borsh(inner_lite)), inner_rest_hash), prev_hash)`.
pub fn block_hash(
    prev_block_hash: &CryptoHash,
    inner_rest_hash: &CryptoHash,
    inner_lite: &InnerLite,
) -> CryptoHash {
    let inner_lite_hash = sha256(&borsh::to_vec(inner_lite).expect("borsh of a fixed struct"));
    combine_hash(&combine_hash(&inner_lite_hash, inner_rest_hash), prev_block_hash)
}

impl BlockHeaderLite {
    pub fn hash(&self) -> CryptoHash {
        block_hash(&self.prev_block_hash, &self.inner_rest_hash, &self.inner_lite)
    }
}

/// Root of a merkle path that starts at `leaf`.
pub fn merkle_root(path: &[MerklePathItem], leaf: CryptoHash) -> CryptoHash {
    path.iter().fold(leaf, |node, item| match item.direction {
        Direction::Left => combine_hash(&item.hash, &node),
        Direction::Right => combine_hash(&node, &item.hash),
    })
}

/// `next_bp_hash` of a block producer set: sha256 over its borsh encoding, a `u32` count followed
/// by each versioned `ValidatorStake`.
pub fn block_producers_hash(block_producers: &[ValidatorStake]) -> CryptoHash {
    sha256(&borsh::to_vec(block_producers).expect("borsh of validator stakes"))
}

/// The message a block producer signs to endorse the block after `block`:
/// `borsh(ApprovalInner::Endorsement(next_block_hash)) ++ (height + 2) as u64 LE`.
pub fn endorsement_message(next_block_hash: &CryptoHash, block_height: u64) -> [u8; 41] {
    let mut message = [0u8; 41];
    // message[0] = 0: the `Endorsement` variant of `ApprovalInner`.
    message[1..33].copy_from_slice(next_block_hash);
    message[33..].copy_from_slice(&(block_height + 2).to_le_bytes());
    message
}
