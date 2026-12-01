//! Builds the borsh arguments of the `mainnet-key-proof` contract from mainnet RPC, and prints
//! them as base64 for `near contract call-function ... base64-args`.
//!
//! Endpoints come from the environment and are never printed, since a keyed URL is a secret:
//! * `MAINNET_RPC_URL`: any mainnet RPC node (`next_light_client_block`, validators);
//! * `PROOF_RPC_URL`: a mainnet node serving `EXPERIMENTAL_light_client_block_state_proof`
//!   that tracks the account's shard;
//! * `CONTRACT_RPC_URL`: an RPC node of the chain the contract runs on.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand};
use mainnet_key_proof::rpc_json;
use mainnet_key_proof::types::{AccessKeyProof, LightClientBlock};
use serde_json::{json, Value};

/// Five minutes.
const DEFAULT_FRESHNESS_WINDOW_NS: u64 = 300_000_000_000;

#[derive(Parser)]
#[command(about = "Builds arguments of the mainnet-key-proof contract from mainnet RPC")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Arguments of `new`: the latest final mainnet block as the checkpoint, and its epoch's
    /// block producers.
    InitArgs {
        #[arg(long, default_value_t = DEFAULT_FRESHNESS_WINDOW_NS)]
        freshness_window_ns: u64,
    },
    /// Arguments of `submit_block`: the block that takes the contract's head into the next epoch.
    /// Prints nothing while the head is in mainnet's current epoch: a proof brings its own fresh
    /// block, and the contract needs one block per epoch to follow the block producers.
    NextBlockArgs {
        #[arg(long)]
        contract: String,
    },
    /// Arguments of `prove_access_key` for the latest final mainnet block.
    ProveArgs {
        #[arg(long)]
        contract: String,
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        public_key: String,
    },
}

fn endpoint(variable: &str) -> Result<String> {
    std::env::var(variable).map_err(|_| anyhow!("{variable} is not set"))
}

/// A JSON-RPC call. Errors name the method and the failure, never the URL.
fn rpc(url: &str, method: &str, params: Value) -> Result<Value> {
    let request = json!({"jsonrpc": "2.0", "id": "key-proof-tool", "method": method, "params": params});
    let response: Value = match ureq::post(url).send_json(request) {
        Ok(response) => response.into_json().with_context(|| format!("{method}: response is not JSON"))?,
        Err(ureq::Error::Status(status, response)) => {
            let body = response.into_string().unwrap_or_default();
            bail!("{method}: HTTP {status}: {}", body.chars().take(500).collect::<String>())
        }
        Err(ureq::Error::Transport(transport)) => {
            bail!("{method}: transport error ({:?}): {}", transport.kind(), transport.message().unwrap_or(""))
        }
    };
    if let Some(error) = response.get("error") {
        bail!("{method}: {error}");
    }
    response.get("result").cloned().ok_or_else(|| anyhow!("{method}: response has no result"))
}

fn view(contract_rpc: &str, contract: &str, method: &str, args: Value) -> Result<Value> {
    let args = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&args)?);
    let result = rpc(
        contract_rpc,
        "query",
        json!({"request_type": "call_function", "finality": "final", "account_id": contract,
               "method_name": method, "args_base64": args}),
    )?;
    let bytes: Vec<u8> = serde_json::from_value(result.get("result").cloned().context("view returned no bytes")?)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn json_err(error: String) -> anyhow::Error {
    anyhow!(error)
}

/// The latest final mainnet block, as a light client block.
fn latest_light_client_block(mainnet: &str) -> Result<Value> {
    let final_height = rpc(mainnet, "block", json!({"finality": "final"}))?["header"]["height"]
        .as_u64()
        .context("final block has no height")?;
    let earlier = rpc(mainnet, "block", json!({"block_id": final_height.saturating_sub(10)}))?;
    let earlier_hash = earlier["header"]["hash"].as_str().context("block has no hash")?;
    let block = rpc(mainnet, "next_light_client_block", json!({"last_block_hash": earlier_hash}))?;
    if block.is_null() {
        bail!("mainnet returned no light client block after height {}", final_height - 10);
    }
    Ok(block)
}

/// Keeps the fewest approvals the contract needs, against the block producers it holds for the
/// block's epoch.
fn prune_approvals(contract_rpc: &str, contract: &str, block: &mut LightClientBlock) -> Result<()> {
    let epoch_id = bs58::encode(block.inner_lite.epoch_id).into_string();
    let producers = view(contract_rpc, contract, "get_block_producers", json!({"epoch_id": epoch_id}))?;
    let producers = producers
        .as_array()
        .ok_or_else(|| anyhow!("the contract holds no block producers of epoch {epoch_id}"))?
        .iter()
        .map(|producer| {
            let stake: u128 = producer["stake"].as_str().context("stake is not a string")?.parse()?;
            Ok((stake, !producer["public_key"].is_null()))
        })
        .collect::<Result<Vec<_>>>()?;
    rpc_json::keep_minimal_approvals(block, &producers).map_err(json_err)
}

/// The contract reads `next_bps` only from a block entering the epoch after its head's.
fn drop_next_bps_within_epoch(head: &Value, block: &mut LightClientBlock) {
    if head["epoch_id"].as_str() == Some(bs58::encode(block.inner_lite.epoch_id).into_string().as_str()) {
        block.next_bps = None;
    }
}

fn print_args<T: borsh::BorshSerialize>(args: &T) -> Result<()> {
    println!("{}", base64::engine::general_purpose::STANDARD.encode(borsh::to_vec(args)?));
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::InitArgs { freshness_window_ns } => {
            let mainnet = endpoint("MAINNET_RPC_URL")?;
            let block = latest_light_client_block(&mainnet)?;
            let checkpoint = rpc_json::light_client_block(&block).map_err(json_err)?;
            let hash = mainnet_key_proof::rpc_json::hash(
                rpc(&mainnet, "block", json!({"block_id": checkpoint.inner_lite.height}))?["header"]["hash"]
                    .as_str()
                    .context("block has no hash")?,
            )
            .map_err(json_err)?;
            let producers = rpc(
                &mainnet,
                "EXPERIMENTAL_validators_ordered",
                json!({"block_id": bs58::encode(hash).into_string()}),
            )?;
            let block_producers = rpc_json::validator_stakes(&producers).map_err(json_err)?;
            let mut checkpoint = checkpoint;
            let stakes: Vec<(u128, bool)> = block_producers
                .iter()
                .map(|mainnet_key_proof::types::ValidatorStake::V1(stake)| {
                    (stake.stake, matches!(stake.public_key, mainnet_key_proof::types::PublicKey::Ed25519(_)))
                })
                .collect();
            rpc_json::keep_minimal_approvals(&mut checkpoint, &stakes).map_err(json_err)?;
            eprintln!(
                "checkpoint: height {} epoch {} with {} block producers",
                checkpoint.inner_lite.height,
                bs58::encode(checkpoint.inner_lite.epoch_id).into_string(),
                block_producers.len()
            );
            print_args(&(checkpoint, block_producers, freshness_window_ns))
        }
        Command::NextBlockArgs { contract } => {
            let mainnet = endpoint("MAINNET_RPC_URL")?;
            let contract_rpc = endpoint("CONTRACT_RPC_URL")?;
            let head = view(&contract_rpc, &contract, "get_head", json!({}))?;
            let head_hash = head["hash"].as_str().context("head has no hash")?;
            let next = rpc(&mainnet, "next_light_client_block", json!({"last_block_hash": head_hash}))?;
            if next.is_null() {
                eprintln!("contract head {} is mainnet's latest light client block", head["height"]);
                return Ok(());
            }
            let mut block = rpc_json::light_client_block(&next).map_err(json_err)?;
            if head["epoch_id"].as_str() == Some(bs58::encode(block.inner_lite.epoch_id).into_string().as_str()) {
                eprintln!("contract head {} is in mainnet's current epoch", head["height"]);
                return Ok(());
            }
            prune_approvals(&contract_rpc, &contract, &mut block)?;
            eprintln!(
                "next block: height {} epoch {} (head {} epoch {})",
                block.inner_lite.height,
                bs58::encode(block.inner_lite.epoch_id).into_string(),
                head["height"],
                head["epoch_id"].as_str().unwrap_or("?"),
            );
            print_args(&block)
        }
        Command::ProveArgs { contract, account_id, public_key } => {
            let proof_rpc = endpoint("PROOF_RPC_URL")?;
            let contract_rpc = endpoint("CONTRACT_RPC_URL")?;
            let head = view(&contract_rpc, &contract, "get_head", json!({}))?;
            let mut block = rpc_json::light_client_block(&latest_light_client_block(&proof_rpc)?)
                .map_err(json_err)?;
            let block_epoch = bs58::encode(block.inner_lite.epoch_id).into_string();
            if Some(block_epoch.as_str()) != head["epoch_id"].as_str()
                && Some(block_epoch.as_str()) != head["next_epoch_id"].as_str()
            {
                bail!(
                    "mainnet is in epoch {block_epoch}, more than one epoch after the contract's head \
                     (height {}): submit the missing epochs first",
                    head["height"]
                );
            }
            drop_next_bps_within_epoch(&head, &mut block);
            prune_approvals(&contract_rpc, &contract, &mut block)?;
            let block_hash = mainnet_key_proof::crypto::block_hash(
                &block.prev_block_hash,
                &block.inner_rest_hash,
                &block.inner_lite,
            );
            let block_hash = bs58::encode(block_hash).into_string();
            let response = rpc(
                &proof_rpc,
                "EXPERIMENTAL_light_client_block_state_proof",
                json!({
                    "block_hash": block_hash,
                    "light_client_head": block_hash,
                    "target": {"target_type": "access_key", "account_id": account_id, "public_key": public_key},
                }),
            )?;
            if response["state_proof"]["value"].is_null() {
                bail!("{account_id} holds no access key {public_key} at mainnet block {block_hash}");
            }
            let proof = AccessKeyProof {
                block: rpc_json::block_header_lite(&response["block_header_lite"]).map_err(json_err)?,
                block_proof: rpc_json::merkle_path(&response["block_proof"]).map_err(json_err)?,
                state_root: rpc_json::hash(response["state_root"].as_str().context("no state_root")?)
                    .map_err(json_err)?,
                state_root_proof: rpc_json::merkle_path(&response["state_root_proof"]).map_err(json_err)?,
                nodes: rpc_json::base64_list(&response["state_proof"]["nodes"]).map_err(json_err)?,
                account_id,
                public_key: rpc_json::public_key(&public_key).map_err(json_err)?,
                head: block,
            };
            eprintln!(
                "proof: block {} height {}, shard {}, {} trie nodes",
                block_hash,
                proof.block.inner_lite.height,
                response["shard_id"],
                proof.nodes.len()
            );
            print_args(&proof)
        }
    }
}
