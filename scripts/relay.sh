#!/usr/bin/env bash
# Moves the contract's head to mainnet's latest light client block, one block per call: the
# last block of every epoch it is behind, then the latest one. With --watch <seconds>, repeats
# after that many seconds; the contract needs one block per mainnet epoch (~7 hours), and a
# node keeps old epochs' blocks for a few epochs only.
# Usage: scripts/relay.sh <contract-account> <signer-account> [--watch <seconds>]
source "$(dirname "$0")/lib.sh"
contract="${1:?usage: relay.sh <contract> <signer> [--watch <seconds>]}"
signer="${2:?usage: relay.sh <contract> <signer> [--watch <seconds>]}"
watch="${4:-}"
[[ "${3:-}" == "--watch" && -z "$watch" ]] && { echo "--watch needs seconds" >&2; exit 1; }
tool="$(cd "$(dirname "$0")/.." && pwd)/target/release/key-proof-tool"
echo "mainnet: $(url_public "$MAINNET_RPC_URL"), contract chain: $(url_public "$CONTRACT_RPC_URL")" >&2

catch_up() {
  local args
  while args=$("$tool" next-block-args --contract "$contract") && [[ -n "$args" ]]; do
    near contract call-function as-transaction "$contract" submit_block base64-args "$args" \
      prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' sign-as "$signer" \
      network-config testnet ${SIGN_WITH:-sign-with-keychain} send
  done
}

while true; do
  catch_up
  [[ -n "$watch" ]] || break
  sleep "$watch"
done
