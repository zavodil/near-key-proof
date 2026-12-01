//! The contract against real mainnet data (`scripts/fetch_fixtures.sh`): the last block of an
//! epoch as the checkpoint, a block entering the next epoch, a later block of that epoch, and a
//! trie proof of `lockup.near`'s STATE in the state that the entering block commits to.

use mainnet_key_proof::crypto::{block_hash, block_producers_hash, merkle_root, sha256};
use mainnet_key_proof::rpc_json;
use mainnet_key_proof::types::{Direction, LightClientBlock, MerklePathItem, ValidatorStake};
use mainnet_key_proof::{trie, Contract};
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;
use serde_json::Value;

const FRESHNESS_WINDOW_NS: u64 = 300_000_000_000;

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn block(name: &str) -> LightClientBlock {
    rpc_json::light_client_block(&fixture(name)).unwrap()
}

fn checkpoint_block_producers() -> Vec<ValidatorStake> {
    rpc_json::validator_stakes(&fixture("checkpoint_block_producers")).unwrap()
}

fn producer_stakes(stakes: &[ValidatorStake]) -> Vec<(u128, bool)> {
    stakes
        .iter()
        .map(|ValidatorStake::V1(stake)| {
            (stake.stake, matches!(stake.public_key, mainnet_key_proof::types::PublicKey::Ed25519(_)))
        })
        .collect()
}

fn hash_of(block: &LightClientBlock) -> [u8; 32] {
    block_hash(&block.prev_block_hash, &block.inner_rest_hash, &block.inner_lite)
}

/// The checkpoint with one approval per block producer of its epoch, the fewest that hold
/// more than 2/3 of the stake.
fn checkpoint() -> LightClientBlock {
    let mut checkpoint = block("checkpoint");
    rpc_json::keep_minimal_approvals(&mut checkpoint, &producer_stakes(&checkpoint_block_producers()))
        .unwrap();
    checkpoint
}

fn setup() -> Contract {
    testing_env!(VMContextBuilder::new().build());
    Contract::new(checkpoint(), checkpoint_block_producers(), FRESHNESS_WINDOW_NS)
}

/// Runs `f` and returns the contract's panic message, whether it came from `require!` or from
/// `env::panic_str` through the mocked blockchain.
fn panic_message(f: impl FnOnce()) -> String {
    let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).expect_err("expected a panic");
    let text = error
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| error.downcast_ref::<&str>().map(|text| text.to_string()))
        .unwrap_or_default();
    match text.split_once("panic_msg: \"") {
        Some((_, rest)) => rest.split('"').next().unwrap_or_default().to_owned(),
        None => text,
    }
}

/// Merkle path of leaf `index` in nearcore's `merklize` of `leaves`.
fn merklize_path(leaves: &[[u8; 32]], index: usize) -> Vec<MerklePathItem> {
    use mainnet_key_proof::crypto::combine_hash;
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut index = index;
    let mut path = Vec::new();
    let mut len = level.len().next_power_of_two();
    while len > 1 {
        let mut next = Vec::new();
        for pair in 0..len / 2 {
            let (left, right) = (2 * pair, 2 * pair + 1);
            if left >= level.len() {
                break;
            }
            if right >= level.len() {
                next.push(level[left]);
                continue;
            }
            if index == left {
                path.push(MerklePathItem { hash: level[right], direction: Direction::Right });
            } else if index == right {
                path.push(MerklePathItem { hash: level[left], direction: Direction::Left });
            }
            next.push(combine_hash(&level[left], &level[right]));
        }
        index /= 2;
        level = next;
        len /= 2;
    }
    path
}

#[test]
fn block_hash_matches_mainnet() {
    let entering = block("entering_epoch");
    let expected = fixture("entering_epoch_block")["header"]["hash"].as_str().unwrap().to_owned();
    assert_eq!(bs58::encode(hash_of(&entering)).into_string(), expected);
}

#[test]
fn next_block_producers_hash_matches_mainnet() {
    for name in ["checkpoint", "entering_epoch", "same_epoch"] {
        let block = block(name);
        assert_eq!(block_producers_hash(block.next_bps.as_ref().unwrap()), block.inner_lite.next_bp_hash);
    }
}

#[test]
fn follows_mainnet_into_the_next_epoch_and_within_it() {
    let mut contract = setup();
    let checkpoint = block("checkpoint");
    assert_eq!(contract.get_head().height, checkpoint.inner_lite.height);

    let mut entering = block("entering_epoch");
    assert_eq!(entering.inner_lite.epoch_id, checkpoint.inner_lite.next_epoch_id);
    let next_bps = checkpoint.next_bps.clone().unwrap();
    rpc_json::keep_minimal_approvals(&mut entering, &producer_stakes(&next_bps)).unwrap();
    let kept = entering.approvals_after_next.iter().filter(|approval| approval.is_some()).count();
    println!("entering block: {kept} of {} approvals kept", next_bps.len());
    let head = contract.submit_block(entering.clone());
    assert_eq!(head.height, entering.inner_lite.height);
    assert_eq!(head.hash, bs58::encode(hash_of(&entering)).into_string());

    let epoch = |hash: [u8; 32]| bs58::encode(hash).into_string();
    assert!(contract.get_block_producers(epoch(checkpoint.inner_lite.epoch_id)).is_none());
    assert!(contract.get_block_producers(epoch(entering.inner_lite.epoch_id)).is_some());
    assert!(contract.get_block_producers(epoch(entering.inner_lite.next_epoch_id)).is_some());

    let mut same_epoch = block("same_epoch");
    rpc_json::keep_minimal_approvals(&mut same_epoch, &producer_stakes(&next_bps)).unwrap();
    assert_eq!(contract.submit_block(same_epoch.clone()).height, same_epoch.inner_lite.height);

    assert_eq!(
        panic_message(|| {
            contract.submit_block(entering.clone());
        }),
        "block is not after the head"
    );
}

#[test]
fn refuses_a_forged_signature() {
    let mut contract = setup();
    let mut entering = block("entering_epoch");
    let signed = entering.approvals_after_next.iter().position(|approval| approval.is_some()).unwrap();
    entering.approvals_after_next[signed].as_mut().unwrap()[0] ^= 1;
    assert_eq!(panic_message(|| { contract.submit_block(entering); }), "approval signature is invalid");
}

#[test]
fn refuses_approvals_of_two_thirds_or_less() {
    let mut contract = setup();
    let mut entering = block("entering_epoch");
    let stakes = producer_stakes(block("checkpoint").next_bps.as_ref().unwrap());
    let total: u128 = stakes.iter().map(|(stake, _)| stake).sum();
    // Drop approvals, smallest stake first kept last, until what is left is at most 2/3.
    let mut order: Vec<usize> = (0..stakes.len()).collect();
    order.sort_by_key(|&index| std::cmp::Reverse(stakes[index].0));
    let mut approved: u128 = 0;
    for index in order {
        if entering.approvals_after_next[index].is_none() {
            continue;
        }
        if (approved + stakes[index].0) * 3 > total * 2 {
            entering.approvals_after_next[index] = None;
        } else {
            approved += stakes[index].0;
        }
    }
    assert_eq!(
        panic_message(|| { contract.submit_block(entering); }),
        "approvals hold 2/3 of the stake or less"
    );
}

#[test]
fn refuses_forged_next_block_producers() {
    let mut contract = setup();
    let mut entering = block("entering_epoch");
    let ValidatorStake::V1(first) = &mut entering.next_bps.as_mut().unwrap()[0];
    first.stake += 1;
    assert_eq!(
        panic_message(|| { contract.submit_block(entering); }),
        "next block producers do not match the block's next_bp_hash"
    );
}

#[test]
fn refuses_a_block_two_epochs_ahead() {
    let mut contract = setup();
    let mut entering = block("entering_epoch");
    entering.inner_lite.epoch_id = entering.inner_lite.next_epoch_id;
    assert_eq!(
        panic_message(|| { contract.submit_block(entering); }),
        "block is not in the head's epoch or the next one"
    );
}

#[test]
fn refuses_a_checkpoint_with_wrong_block_producers() {
    testing_env!(VMContextBuilder::new().build());
    let mut producers = checkpoint_block_producers();
    producers.swap(0, 1);
    let message =
        panic_message(|| { Contract::new(checkpoint(), producers, FRESHNESS_WINDOW_NS); });
    assert_eq!(message, "approval signature is invalid");
}

/// The state the entering block commits to holds `lockup.near`'s STATE: the trie proof from
/// mainnet RPC leads from one shard's state root to the value, and that root is a leaf of the
/// block's `prev_state_root`.
#[test]
fn trie_proof_of_mainnet_state_under_a_block() {
    let entering = block("entering_epoch");
    let chunks = fixture("entering_epoch_block")["chunks"].as_array().unwrap().clone();
    let state_roots: Vec<[u8; 32]> = chunks
        .iter()
        .map(|chunk| rpc_json::hash(chunk["prev_state_root"].as_str().unwrap()).unwrap())
        .collect();
    let leaves: Vec<[u8; 32]> = state_roots.iter().map(|root| sha256(root)).collect();

    let proof = fixture("lockup_state_proof");
    // `view_state` returns the trie nodes in `proof` and the values apart; the leaf commits to
    // the value's sha256, which `lookup` checks.
    let expected_value = rpc_json::base64_list(&serde_json::json!([proof["values"][0]["value"]])).unwrap()[0].clone();
    let mut nodes = rpc_json::base64_list(&proof["proof"]).unwrap();
    nodes.push(expected_value.clone());
    let mut key = vec![9u8];
    key.extend_from_slice(b"lockup.near,STATE");

    let found: Vec<usize> = (0..state_roots.len())
        .filter(|&shard| trie::lookup(&state_roots[shard], &key, &nodes).ok().flatten().as_ref() == Some(&expected_value))
        .collect();
    assert_eq!(found.len(), 1, "exactly one shard's state root leads to the value");
    let shard = found[0];
    let path = merklize_path(&leaves, shard);
    assert_eq!(merkle_root(&path, leaves[shard]), entering.inner_lite.prev_state_root);
    println!("lockup.near STATE: shard index {shard}, {} trie nodes, {} bytes", nodes.len(), nodes.iter().map(Vec::len).sum::<usize>());

    // Another key of the same account is absent; a node changed by one bit breaks the path.
    let mut absent = vec![9u8];
    absent.extend_from_slice(b"lockup.near,STATF");
    assert_eq!(trie::lookup(&state_roots[shard], &absent, &nodes), Ok(None));
    let mut on_path = 0;
    for index in 0..nodes.len() {
        let mut without = nodes.clone();
        without.remove(index);
        if trie::lookup(&state_roots[shard], &key, &without) == Ok(Some(expected_value.clone())) {
            continue;
        }
        on_path += 1;
        let mut forged = nodes.clone();
        forged[index][0] ^= 1;
        assert_ne!(
            trie::lookup(&state_roots[shard], &key, &forged).ok().flatten(),
            Some(expected_value.clone()),
            "a forged node {index} still proves the value"
        );
    }
    assert!(on_path >= 3, "the value is {on_path} nodes deep");
}

