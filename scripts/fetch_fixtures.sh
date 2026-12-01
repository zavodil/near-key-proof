#!/usr/bin/env bash
# Mainnet data for contract/tests/mainnet_data.rs: an epoch's last light client block with
# its epoch's block producers, the next epoch's latest light client block (entering a new
# epoch), a later one in the same epoch, and a trie proof of `lockup.near`'s STATE under it.
source "$(dirname "$0")/lib.sh"
out="$(dirname "$0")/../contract/tests/fixtures"
mkdir -p "$out"
echo "mainnet: $(url_public "$MAINNET_RPC_URL")" >&2
m() { rpc "$MAINNET_RPC_URL" "$@"; }

final=$(m block '{"finality":"final"}')
final_height=$(jq .header.height <<<"$final")
# A block two epochs back: next_light_client_block from it returns the last block of the
# epoch before the current one.
epoch_start=$(m block "{\"block_id\":\"$(jq -r .header.next_epoch_id <<<"$final")\"}" | jq .header.height)
two_back=$(m block "{\"block_id\":$((epoch_start - 43200 - 100))}" | jq -r .header.hash)
checkpoint=$(m next_light_client_block "{\"last_block_hash\":\"$two_back\"}")
checkpoint_hash=$(m block "{\"block_id\":$(jq .inner_lite.height <<<"$checkpoint")}" | jq -r .header.hash)
jq . <<<"$checkpoint" > "$out/checkpoint.json"
m EXPERIMENTAL_validators_ordered "{\"block_id\":\"$checkpoint_hash\"}" > "$out/checkpoint_block_producers.json"

entering=$(m next_light_client_block "{\"last_block_hash\":\"$checkpoint_hash\"}")
jq . <<<"$entering" > "$out/entering_epoch.json"
entering_height=$(jq .inner_lite.height <<<"$entering")
entering_hash=$(m block "{\"block_id\":$entering_height}" | jq -r .header.hash)
m block "{\"block_id\":\"$entering_hash\"}" > "$out/entering_epoch_block.json"
m query "{\"request_type\":\"view_state\",\"block_id\":\"$(jq -r .prev_block_hash <<<"$entering")\",\"account_id\":\"lockup.near\",\"prefix_base64\":\"\",\"include_proof\":true}" \
  > "$out/lockup_state_proof.json"

# A later block of the same epoch, once mainnet has finalized past `entering`.
later=null
for _ in $(seq 1 30); do
  later=$(m next_light_client_block "{\"last_block_hash\":\"$entering_hash\"}")
  [[ "$later" != null ]] && break
  sleep 2
done
jq . <<<"$later" > "$out/same_epoch.json"

echo "checkpoint $(jq .inner_lite.height <<<"$checkpoint") (epoch $(jq -r .inner_lite.epoch_id <<<"$checkpoint")), entering $entering_height, same epoch $(jq .inner_lite.height <<<"$later"), final $final_height" >&2
