# near-key-proof

Prove, on a NEAR fork (a separate chain running nearcore), that a **NEAR mainnet account
currently holds a given full access public key**. The fork checks the user's signature itself;
this repository proves that the key belongs to the account.

Beyond a checkpoint given at deployment and NEAR's own consensus assumptions, nothing is trusted:
the contract checks mainnet's validator signatures, merkle paths and the state trie itself. The
node and the relayer that supply data can lie; they cannot make the contract accept a lie.

## What the proof is, and why it can be trusted

It is a light client proof: the data a NEAR light client checks (NEP-25) plus a path in the state
trie. Not a ZK proof, and not an oracle's word. It has two kinds of parts:

- **Validator signatures** (ed25519) over a mainnet block H. They tie H to mainnet.
- **Hashes and merkle paths** from H down to the access key. They tie the key to H.

Why it cannot be forged:

1. **Hashes bind everything below the head.** H's hash covers its header, and the header holds
   `block_merkle_root` (all earlier blocks) and `prev_state_root` (the state roots of all
   shards). A state root covers the whole shard state through the trie. Changing any byte on the
   way (the key, its permission, a trie node, a state root) changes every hash above it up to H's,
   so a forgery that keeps H's hash needs a sha256 collision or second preimage.
2. **Signatures bind the head to mainnet.** H's hash is inside the message the validators sign.
   Getting more than 2/3 of the epoch's stake to sign a block takes their private keys: an
   ed25519 forgery, or control of that stake.
3. **The validator set is bound as well.** From the checkpoint on, each epoch's block producers
   are accepted only as the set the previous epoch's producers signed (`next_bp_hash`).

So it does not matter who builds or sends the proof: our node, a relayer or the user. A proof that
passes can be built only from blocks mainnet's validators have finalized. A false "yes" needs one
of: broken sha256 or ed25519; more than 2/3 of block producer stake, or of the chunk validators of
the account's shard; or control of the checkpoint or of the contract account (see Trust and limits).

What a passing proof states: in the state that final mainnet block B commits to, at most
`freshness_window_ns` old, the account has this key with `FullAccess`. A full node reads the same
fact from its database; the contract checks it without one.

## Where the contract runs

Testnet is only the host here. Its consensus plays no part in the mainnet facts: those rest on
mainnet's validator signatures alone. Any chain running nearcore can host the contract, a private
fork included: it needs the stock `sha256` and `ed25519_verify` host functions and room for
~13 Tgas per call (more for a block entering an epoch).

The host chain is still trusted for two things:

- executing the contract as written and keeping its state (the head, the block producer sets);
- the clock: freshness compares B's timestamp with the host's block timestamp. Host validators
  that set the time back would make a proof from before a key was deleted fresh again.

On a private fork both come down to the fork's own validators, whom its users already trust for
everything else.

## How the contract decides

`prove_access_key(proof)` answers yes only if every step below holds. Each step relies only on the
one before it; the first rests on the checkpoint given at deployment.

1. **The contract knows mainnet's block producers.** `new` takes a mainnet block and the block
   producers (keys, stakes) of its epoch: the one trusted input. Each next epoch's set is learned
   from a block entering that epoch: it lists the next set (`next_bps`), whose hash must equal the
   block's `next_bp_hash`, which the current set has signed (NEP-25). See `Contract::accept`.
2. **The head block H is mainnet's.** H comes with the validators' approvals of the block after
   it. Each ed25519 signature is verified against the block producers of H's epoch, and the
   signers must hold more than 2/3 of that epoch's stake; such a block is final on mainnet. See
   `check_approvals`.
3. **Block B is in H's history.** B is H itself (the usual case, no path needed) or an earlier
   block, with a merkle path from B's hash to `H.block_merkle_root`, the root over all blocks
   before H (`block_proof`).
4. **B is fresh.** B's timestamp is at most `freshness_window_ns` (set at `new`, 5 min here)
   behind the fork's clock.
5. **The state root is B's.** A block header commits to the state of every shard:
   `prev_state_root` is a merkle root over the shards' state roots. A merkle path from
   `sha256(state_root)` to B's `prev_state_root` makes `state_root` one of them
   (`state_root_proof`).
6. **The key is in that state.** Trie nodes lead from `state_root` to the key
   `0x02 ‖ account_id ‖ 0x02 ‖ borsh(public_key)`; a node is read only if its sha256 is the
   reference its parent holds, so extra or forged nodes are never used (`trie::lookup`).
7. **It is a full access key.** The value is `AccessKey { nonce: u64, permission }`, and the
   permission must be `FullAccess`: exactly 9 bytes, tag 1.

The answer is `{account_id, public_key, nonce, block_hash, block_height, block_timestamp_ns}`;
any failed step panics with the step's reason.

Approvals are aligned with the block producers of H's epoch, one slot each. At the last block of
an epoch mainnet appends slots for the next epoch's new producers; as in NEP-25, only the epoch's
own producers count, and the tool drops the extra slots.

## Code

| Part | Where |
|---|---|
| Light client, `prove_access_key`, views | [contract/src/lib.rs](contract/src/lib.rs) |
| Block hash, merkle path, `next_bp_hash`, approval message | [contract/src/crypto.rs](contract/src/crypto.rs) |
| Trie lookup over recorded nodes (a decoder of nearcore's `RawTrieNodeWithSize`) | [contract/src/trie.rs](contract/src/trie.rs) |
| Borsh mirrors of nearcore types (field order and tags are mainnet's) | [contract/src/types.rs](contract/src/types.rs) |
| Tests on real mainnet data | [contract/tests/mainnet_data.rs](contract/tests/mainnet_data.rs), data from [scripts/fetch_fixtures.sh](scripts/fetch_fixtures.sh) |
| RPC JSON → contract arguments; choice of approvals | [contract/src/rpc_json.rs](contract/src/rpc_json.rs), [tool/src/main.rs](tool/src/main.rs) |
| Deploy, relayer, proof | [scripts/deploy.sh](scripts/deploy.sh), [scripts/relay.sh](scripts/relay.sh), [scripts/prove.sh](scripts/prove.sh) |
| nearcore patch: RPC `EXPERIMENTAL_light_client_block_state_proof` | [zavodil/nearcore@18ec51e](https://github.com/zavodil/nearcore/commit/18ec51e8ab0bf1c09c1853bff52c384be5df641d), branch `access-key-proof` on tag 2.14.1 |

### Why a nearcore patch

Stock RPC has no state proof for an access key against a block header (`view_state` proves
contract data only; `EXPERIMENTAL_light_client_state_proof` exists for SPICE blocks only). The
patch adds a read-only method that records the trie nodes of one key in the view trie, for a
pre-SPICE block:

```json
{"method": "EXPERIMENTAL_light_client_block_state_proof",
 "params": {"block_hash": "<B>", "light_client_head": "<H>",
            "target": {"target_type": "access_key", "account_id": "root.near", "public_key": "ed25519:…"}}}
→ {block_header_lite, block_proof, shard_id, state_root, state_root_proof,
   state_proof: {value, nodes}}
```

No consensus, database or network change: the patched binary runs on the same data directory
as stock 2.14.1 (`db 51`, protocol 88) and can be swapped back. The node must track the
account's shard. Covered by `test_light_client_block_state_proof` in the patch (test-loop:
presence, absence before the key was added, a forged value and a foreign state root refused).

## On testnet: `keyproof.testnet`

| What | Transaction | Gas | Arguments |
|---|---|---|---|
| Deploy + `new` (checkpoint, 100 block producers) | [E3664m3M…](https://testnet.nearblocks.io/txns/E3664m3MDrFRy26YBhmMGMWi6fGjP6ngy9q8Qshh2w4e) | 17.9 Tgas | 20 KB |
| `prove_access_key` `root.near` → FullAccess, nonce 196139067000000 (= mainnet `view_access_key`) | [3FqYRkXd…](https://testnet.nearblocks.io/txns/3FqYRkXdbRs3TwimWXUa2uskqimkFiYU8hMWvd24gLkC) | 10.2 Tgas | 6.7 KB |
| `prove_access_key` a FunctionCall key of `vadim.near` → refused, `the access key is not a full access key` | [23zHeuMq…](https://testnet.nearblocks.io/txns/23zHeuMqC8jKQBGvMtshdR2wUEEzz5vMBzaZrdsG7NV5) | 8.9 Tgas | |
| `submit_block` within an epoch | [72U63Vof…](https://testnet.nearblocks.io/txns/72U63VofnMxor8993kjPYSGTg31YSgq7xnEF8EREzU84) | 12.5 Tgas | 3.5 KB |

### Proof size and cost

A measured proof (`root.near`, block 227072634) is 6401 bytes of borsh:

| Part | Bytes |
|---|---|
| Head: header fields (304) + 100 approval slots + the kept signatures (30 × 64 here) | 2329 |
| Header of the block whose state is proven (B = H) | 272 |
| `block_proof` (empty, B = H) | 4 |
| `state_root` + `state_root_proof` (4 hashes, 10 shards) | 168 |
| Trie nodes on the path + the value (20 entries) | 3582 |
| Account id + public key | 46 |

The tool keeps the fewest signatures that hold over 2/3 of the stake, largest stakes first; how
many that takes depends on who signed the block: 30 to 53 of 100 seen so far. Gas is dominated by
`ed25519_verify` (210 Ggas each), hence 8.9–12.5 Tgas per call above. A block entering a new
epoch also carries the next 100 block producers (~10 KB) and hashes them. Assembling a proof
(`prove-args`: six RPC calls to the patched node and the contract's chain) takes ~1.8 s.

## Trust and limits

- **Trusted:** the checkpoint passed to `new`, and whoever can deploy code to the contract
  account. The testnet account has a full access key; on the fork, remove its keys or put it
  under a DAO, and publish the `new` arguments so anyone can compare them with mainnet.
- **Consensus assumptions** (as for any NEAR light client): more than 2/3 of block producer
  stake is honest, and so are the chunk validators of the account's shard — the contract does
  not re-execute state transitions, a node tracking the shard does.
- **Freshness:** a key deleted at time T is still proven until T + window. The state a block
  commits to lags it by 1–2 blocks.
- **Relayer:** one `submit_block` per mainnet epoch (~7 h). A proof can itself carry the head one
  epoch forward, not more. If the relayer is down for more than ~5 epochs, catching up needs an
  archival RPC.
- **Scope:** presence of a full access key only. `FunctionCall`, `GasKeyFunctionCall`,
  `GasKeyFullAccess` are refused; ML-DSA access keys are not supported. Absence is not proven:
  `state_root_proof` is not bound to the shard index, which is safe for presence only.
- **Stops, does not lie** (fail closed) on: SPICE headers on mainnet, any change to the header,
  approval message, `next_bp_hash`, trie node or `AccessKey` encoding, or more than 1/3 of stake
  on non-ed25519 validator keys (their approvals are not verified, their stake still counts).
- **Integration on the fork:** read the `prove_access_key` result in a callback and check the
  promise succeeded; take `account_id` and `public_key` from the result, not from the caller;
  bind the user's signature to the fork's id and a nonce.
- **Not reviewed or fuzzed.** The trie decoder is this repository's own, not a library: review
  it first.

## Run

```bash
cargo test -p mainnet-key-proof --features rpc-json        # mainnet data in contract/tests/fixtures
scripts/fetch_fixtures.sh                                  # refresh the fixtures from mainnet
(cd contract && cargo near build non-reproducible-wasm)
cargo build -p key-proof-tool --release

scripts/deploy.sh <contract>.testnet
scripts/relay.sh <contract>.testnet <signer>.testnet --watch 3600
PROOF_RPC_URL=http://<patched-node>:3030 \
  scripts/prove.sh <contract>.testnet <signer>.testnet <account>.near ed25519:<key>
```

RPC endpoints: `MAINNET_RPC_URL`, `CONTRACT_RPC_URL` (default: FastNEAR with the key from
near-cli's config), `PROOF_RPC_URL` (the patched node). They are never printed.
`SIGN_WITH=sign-with-legacy-keychain` for keys in `~/.near-credentials`.

## How the proof could be broken

Assuming the relayer keeps the contract's head within one epoch of mainnet. The relayer cannot
forge anything; what it must do is not fall behind. A false "yes" then takes one of:

1. **The contract account or the checkpoint.** Whoever can deploy to the contract account can
   replace the code; a `new` given another chain's block and validators follows that chain. Fix
   by removing the account's keys (or a DAO) and publishing the `new` arguments.
2. **More than 2/3 of block producer stake** signing a block that is not mainnet's, or the keys
   of that stake leaking. Mainnet itself is broken at that point. If the contract fell many epochs
   behind, the keys of validators that have since left would be enough (a long-range attack);
   relaying every epoch closes that.
3. **The chunk validators of the account's shard.** With more than 2/3 of their stake, they can
   endorse a state transition that adds the key; block producers include the chunk honestly and
   the contract, which does not re-execute, accepts it. Nodes tracking the shard would see it.
4. **Cryptography:** a sha256 collision or second preimage, or an ed25519 forgery.
5. **The host chain's validators.** They execute the contract and set its clock; turning the
   clock back replays a proof from before a key was deleted.
6. **A bug here.** The trie decoder ([contract/src/trie.rs](contract/src/trie.rs)) and the byte
   layouts ([contract/src/types.rs](contract/src/types.rs)) are checked against mainnet data, not
   fuzzed or reviewed: a decoder that returns another key's value would be a forgery.

Not forgeries, but a "yes" read wrongly:

- A key deleted less than `freshness_window_ns` ago is still proven.
- An account deleted and re-created by someone else: the proof is about the new owner.
- An account whose contract adds full access keys on someone else's call: such a key is real.
- On the fork: a callback that does not check the promise succeeded, an account or key taken from
  the caller instead of the result, a user signature not bound to the fork's id and a nonce.

## How permissionless it is

- **Anyone can submit blocks and proofs.** `submit_block` and `prove_access_key` are open; the
  contract rejects any block without signatures of more than 2/3 of the current mainnet stake, so
  nobody needs to check what a relayer sends.
- **Anyone can relay.** A dishonest relayer can only stop; one honest relayer is enough to keep
  the contract current (1-of-N honesty, for liveness only).
- **Anyone can serve proofs.** The nearcore patch is open; any node running it will do, ours is
  just one.

Two places are not permissionless:

1. **The checkpoint given to `new`** is taken on trust (a trusted, or weak subjectivity,
   checkpoint). Anyone can compare the `new` arguments in the deploy transaction with mainnet,
   but nothing does it automatically.
2. **The contract account's keys.** While they exist, their holder can replace the code. Remove
   them or hand the account to a DAO.

After that, the model is trust-minimized: a checkpoint trusted once, and the honest 2/3
supermajority that mainnet itself rests on.
