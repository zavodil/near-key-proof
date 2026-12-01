#!/usr/bin/env bash
# Deploys the contract to CONTRACT on testnet and initializes it with the latest final mainnet
# block as the checkpoint. Usage: scripts/deploy.sh <contract-account> [freshness-window-ns]
source "$(dirname "$0")/lib.sh"
contract="${1:?usage: deploy.sh <contract-account> [freshness-window-ns]}"
window="${2:-300000000000}"
root="$(cd "$(dirname "$0")/.." && pwd)"
wasm="$root/target/near/mainnet_key_proof/mainnet_key_proof.wasm"
[[ -f "$wasm" ]] || { echo "build first: (cd contract && cargo near build non-reproducible-wasm)" >&2; exit 1; }
echo "mainnet: $(url_public "$MAINNET_RPC_URL")" >&2
args=$("$root/target/release/key-proof-tool" init-args --freshness-window-ns "$window")
near contract deploy "$contract" use-file "$wasm" \
  with-init-call new base64-args "$args" prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' \
  network-config testnet ${SIGN_WITH:-sign-with-keychain} send
