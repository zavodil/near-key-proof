//! Conversion of nearcore RPC JSON into the contract's argument types, and the choice of
//! approvals a submitted block carries.

use crate::types::{
    BlockHeaderLite, CryptoHash, Direction, InnerLite, LightClientBlock, MerklePathItem, PublicKey,
    ValidatorStake, ValidatorStakeV1, ML_DSA_65_PUBLIC_KEY_LENGTH,
};
use base64::Engine;
use serde_json::Value;

type Result<T> = std::result::Result<T, String>;

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    value.get(name).ok_or_else(|| format!("missing field `{name}`"))
}

fn str_field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    field(value, name)?.as_str().ok_or_else(|| format!("field `{name}` is not a string"))
}

pub fn hash(text: &str) -> Result<CryptoHash> {
    bs58::decode(text)
        .into_vec()
        .map_err(|error| format!("`{text}` is not base58: {error}"))?
        .try_into()
        .map_err(|_| format!("`{text}` is not a 32-byte hash"))
}

fn hash_field(value: &Value, name: &str) -> Result<CryptoHash> {
    hash(str_field(value, name)?)
}

fn decimal_field<T: std::str::FromStr>(value: &Value, name: &str) -> Result<T> {
    str_field(value, name)?.parse().map_err(|_| format!("field `{name}` is not a decimal number"))
}

/// `ed25519:<base58>`, `secp256k1:<base58>` or `mldsa65:<base58>`.
pub fn public_key(text: &str) -> Result<PublicKey> {
    let (curve, data) = text.split_once(':').ok_or_else(|| format!("`{text}` has no key type"))?;
    let bytes = bs58::decode(data).into_vec().map_err(|error| format!("`{text}`: {error}"))?;
    let wrong_length = || format!("`{text}` has a wrong length for {curve}");
    Ok(match curve {
        "ed25519" => PublicKey::Ed25519(bytes.try_into().map_err(|_| wrong_length())?),
        "secp256k1" => PublicKey::Secp256k1(bytes.try_into().map_err(|_| wrong_length())?),
        "mldsa65" => {
            let key: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] =
                bytes.try_into().map_err(|_| wrong_length())?;
            PublicKey::MlDsa65(Box::new(key))
        }
        _ => return Err(format!("`{text}` has an unknown key type")),
    })
}

fn inner_lite(value: &Value) -> Result<InnerLite> {
    if value.get("chunk_execution_root").is_some_and(|root| !root.is_null()) {
        return Err("block commits to state through chunk execution results (SPICE)".into());
    }
    Ok(InnerLite {
        height: field(value, "height")?.as_u64().ok_or("field `height` is not a number")?,
        epoch_id: hash_field(value, "epoch_id")?,
        next_epoch_id: hash_field(value, "next_epoch_id")?,
        prev_state_root: hash_field(value, "prev_state_root")?,
        prev_outcome_root: hash_field(value, "outcome_root")?,
        timestamp: decimal_field(value, "timestamp_nanosec")?,
        next_bp_hash: hash_field(value, "next_bp_hash")?,
        block_merkle_root: hash_field(value, "block_merkle_root")?,
    })
}

/// A `ValidatorStakeView` list, as in `next_bps` or `EXPERIMENTAL_validators_ordered`.
pub fn validator_stakes(value: &Value) -> Result<Vec<ValidatorStake>> {
    value
        .as_array()
        .ok_or("validator stakes are not a list")?
        .iter()
        .map(|stake| {
            Ok(ValidatorStake::V1(ValidatorStakeV1 {
                account_id: str_field(stake, "account_id")?.to_owned(),
                public_key: public_key(str_field(stake, "public_key")?)?,
                stake: decimal_field(stake, "stake")?,
            }))
        })
        .collect()
}

/// A `LightClientBlockView`. Approvals other than ed25519 are dropped: the contract does not
/// verify them.
pub fn light_client_block(value: &Value) -> Result<LightClientBlock> {
    let next_bps = match field(value, "next_bps")? {
        Value::Null => None,
        next_bps => Some(validator_stakes(next_bps)?),
    };
    let approvals_after_next = field(value, "approvals_after_next")?
        .as_array()
        .ok_or("`approvals_after_next` is not a list")?
        .iter()
        .map(|approval| match approval {
            Value::Null => Ok(None),
            Value::String(text) => match text.strip_prefix("ed25519:") {
                Some(data) => {
                    let bytes = bs58::decode(data)
                        .into_vec()
                        .map_err(|error| format!("approval `{text}`: {error}"))?;
                    Ok(Some(bytes.try_into().map_err(|_| format!("approval `{text}` is not 64 bytes"))?))
                }
                None => Ok(None),
            },
            _ => Err("approval is neither a string nor null".to_owned()),
        })
        .collect::<Result<_>>()?;
    Ok(LightClientBlock {
        prev_block_hash: hash_field(value, "prev_block_hash")?,
        next_block_inner_hash: hash_field(value, "next_block_inner_hash")?,
        inner_lite: inner_lite(field(value, "inner_lite")?)?,
        inner_rest_hash: hash_field(value, "inner_rest_hash")?,
        next_bps,
        approvals_after_next,
    })
}

/// A `LightClientBlockLiteView`.
pub fn block_header_lite(value: &Value) -> Result<BlockHeaderLite> {
    Ok(BlockHeaderLite {
        prev_block_hash: hash_field(value, "prev_block_hash")?,
        inner_rest_hash: hash_field(value, "inner_rest_hash")?,
        inner_lite: inner_lite(field(value, "inner_lite")?)?,
    })
}

pub fn merkle_path(value: &Value) -> Result<Vec<MerklePathItem>> {
    value
        .as_array()
        .ok_or("merkle path is not a list")?
        .iter()
        .map(|item| {
            Ok(MerklePathItem {
                hash: hash_field(item, "hash")?,
                direction: match str_field(item, "direction")? {
                    "Left" => Direction::Left,
                    "Right" => Direction::Right,
                    other => return Err(format!("unknown merkle direction `{other}`")),
                },
            })
        })
        .collect()
}

/// A list of base64 strings, as trie nodes in a state proof.
pub fn base64_list(value: &Value) -> Result<Vec<Vec<u8>>> {
    value
        .as_array()
        .ok_or("expected a list of base64 strings")?
        .iter()
        .map(|item| {
            let text = item.as_str().ok_or("list item is not a string")?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|error| format!("`{text}` is not base64: {error}"))
        })
        .collect()
}

/// Keeps one approval entry per block producer of the block's epoch, and of those the fewest
/// signatures that hold more than 2/3 of the stake, largest stakes first, so the contract
/// verifies as few signatures as it can. `producers` are the epoch's block producers in
/// mainnet's order: each one's stake, and whether the contract can verify its approval.
///
/// The last block of an epoch carries more approvals than its epoch has block producers: the
/// block producers of the next epoch that are new are appended after them. Those are dropped.
pub fn keep_minimal_approvals(
    block: &mut LightClientBlock,
    producers: &[(u128, bool)],
) -> Result<()> {
    if block.approvals_after_next.len() > producers.len() {
        block.approvals_after_next.truncate(producers.len());
    }
    if block.approvals_after_next.len() != producers.len() {
        return Err(format!(
            "block has {} approvals, the epoch has {} block producers",
            block.approvals_after_next.len(),
            producers.len()
        ));
    }
    let total: u128 = producers.iter().map(|(stake, _)| stake).sum();
    let mut signed: Vec<(usize, u128)> = block
        .approvals_after_next
        .iter()
        .zip(producers)
        .enumerate()
        .filter(|(_, (approval, (_, verifiable)))| approval.is_some() && *verifiable)
        .map(|(index, (_, (stake, _)))| (index, *stake))
        .collect();
    signed.sort_by(|a, b| b.1.cmp(&a.1));
    let mut approved: u128 = 0;
    let mut keep = vec![false; producers.len()];
    for (index, stake) in signed {
        if approved * 3 > total * 2 {
            break;
        }
        approved += stake;
        keep[index] = true;
    }
    if approved * 3 <= total * 2 {
        return Err("verifiable approvals hold 2/3 of the stake or less".into());
    }
    for (approval, keep) in block.approvals_after_next.iter_mut().zip(keep) {
        if !keep {
            *approval = None;
        }
    }
    Ok(())
}
