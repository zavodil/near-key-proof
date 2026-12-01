#!/usr/bin/env bash
# Proves on the contract that ACCOUNT holds PUBLIC_KEY as a full access key on mainnet now.
# PROOF_RPC_URL is a mainnet node with EXPERIMENTAL_light_client_block_state_proof.
# Usage: scripts/prove.sh <contract-account> <signer-account> <mainnet-account> <public-key>
source "$(dirname "$0")/lib.sh"
contract="${1:?usage: prove.sh <contract> <signer> <mainnet-account> <public-key>}"
signer="${2:?usage: prove.sh <contract> <signer> <mainnet-account> <public-key>}"
account="${3:?usage: prove.sh <contract> <signer> <mainnet-account> <public-key>}"
public_key="${4:?usage: prove.sh <contract> <signer> <mainnet-account> <public-key>}"
: "${PROOF_RPC_URL:?set PROOF_RPC_URL to the mainnet node that serves the state proof}"
export PROOF_RPC_URL
tool="$(cd "$(dirname "$0")/.." && pwd)/target/release/key-proof-tool"
echo "proof node: $(url_public "$PROOF_RPC_URL"), contract chain: $(url_public "$CONTRACT_RPC_URL")" >&2
args=$("$tool" prove-args --contract "$contract" --account-id "$account" --public-key "$public_key")
near contract call-function as-transaction "$contract" prove_access_key base64-args "$args" \
  prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as "$signer" \
  network-config testnet ${SIGN_WITH:-sign-with-keychain} send
