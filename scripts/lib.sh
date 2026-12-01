#!/usr/bin/env bash
# Endpoints for the scripts. A keyed URL is a secret: it is exported for the tool and curl,
# and never printed. `MAINNET_RPC_URL` / `CONTRACT_RPC_URL` already in the environment win;
# otherwise the FastNEAR key comes from FASTNEAR_API_KEY or near-cli's config.
set -euo pipefail

fastnear_key() {
  local network="$1" cfg key
  [[ -n "${FASTNEAR_API_KEY:-}" ]] && { printf '%s' "$FASTNEAR_API_KEY"; return 0; }
  for cfg in "${NEAR_CLI_CONFIG:-}" \
             "$HOME/Library/Application Support/near-cli/config.toml" \
             "${XDG_CONFIG_HOME:-$HOME/.config}/near-cli/config.toml"; do
    [[ -n "$cfg" && -r "$cfg" ]] || continue
    key=$(grep -oE "rpc\.${network}\.fastnear\.com/?\?apiKey=[^\"'&[:space:]]+" "$cfg" 2>/dev/null | head -1 | sed 's/.*apiKey=//')
    [[ -n "$key" ]] && { printf '%s' "$key"; return 0; }
  done
  return 1
}

fastnear_url() {
  local network="$1" key
  if key="$(fastnear_key "$network")"; then
    printf 'https://rpc.%s.fastnear.com/?apiKey=%s' "$network" "$key"
  else
    echo "⚠ no FastNEAR API key for $network: using the unkeyed RPC, expect rate limits" >&2
    printf 'https://rpc.%s.fastnear.com' "$network"
  fi
}

export MAINNET_RPC_URL="${MAINNET_RPC_URL:-$(fastnear_url mainnet)}"
export CONTRACT_RPC_URL="${CONTRACT_RPC_URL:-$(fastnear_url testnet)}"

# The host of an endpoint and whether a key is on it: what a log may show.
url_public() { printf '%s %s' "${1%%\?*}" "$([[ "$1" == *apiKey=* ]] && echo '(keyed)' || echo '(unkeyed)')"; }

# rpc <url> <method> <params-json>: the `result`, or the error on stderr and exit 1.
rpc() {
  local response
  response=$(curl -sS -m 60 -X POST "$1" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}")
  if jq -e '.error' >/dev/null <<<"$response"; then
    echo "$2: $(jq -c .error <<<"$response")" >&2
    return 1
  fi
  jq '.result' <<<"$response"
}
