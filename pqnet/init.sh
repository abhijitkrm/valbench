#!/usr/bin/env bash
# init.sh N MODE — runs inside the pqnet image and writes /net/node0..node{N-1}.
# MODE: ed25519 | mldsa | mixed (first half of the validators ML-DSA-65).
# Each node runs in its own container with host name nodeI and default ports.
# Env: FULLNODES=K adds non-validator nodes node{N}..node{N+K-1}; STAKES=a,b,c
# gives validator i a self-bond of that many units of 1e21 atest (default 1 each);
# SNAPSHOT_INTERVAL=B makes every node keep state-sync snapshots every B blocks;
# PUBKEY_TYPES sets the genesis consensus key types allowed.
set -euo pipefail
N=$1 MODE=$2
FULL=${FULLNODES:-0}
IFS=, read -r -a STAKE <<< "${STAKES:-}"
CHAIN=pqbench-1
KR="--keyring-backend test"
LOADKEYS=${LOADKEYS:-1024}
TYPES=${PUBKEY_TYPES:-'["ed25519","ml_dsa_65"]'}
cd /net
echo "$N $MODE $FULL" > net.txt
for i in $(seq 0 $((N-1))); do
  algo=ed25519
  case $MODE in mldsa) algo=ml_dsa_65 ;; mixed) [ "$i" -lt $((N/2)) ] && algo=ml_dsa_65 ;; ed25519) ;; *) echo "init: MODE ed25519|mldsa|mixed" >&2; exit 1 ;; esac
  evmd init "val$i" --chain-id $CHAIN --default-denom atest --consensus-key-algo $algo --home "node$i" >/dev/null 2>&1
  evmd keys add "val$i" $KR --algo eth_secp256k1 --home "node$i" >/dev/null 2>&1
  echo $algo > "node$i/algo"
done
G=node0/config/genesis.json
j() { jq "$1" "$G" > "$G.tmp" && mv "$G.tmp" "$G"; }
# Upstream local_node.sh genesis settings, plus the allowed consensus key types.
j '.app_state.staking.params.bond_denom="atest" | .app_state.staking.params.key_rotation_fee.denom="atest"'
j '.app_state.gov.params.min_deposit[0].denom="atest" | .app_state.gov.params.expedited_min_deposit[0].denom="atest"'
j '.app_state.gov.params.voting_period="30s" | .app_state.gov.params.max_deposit_period="30s" | .app_state.gov.params.expedited_voting_period="15s"'
j '.app_state.evm.params.evm_denom="atest" | .app_state.mint.params.mint_denom="atest"'
j '.app_state.bank.denom_metadata=[{"description":"bench","denom_units":[{"denom":"atest","exponent":0,"aliases":[]},{"denom":"test","exponent":18,"aliases":[]}],"base":"atest","display":"test","name":"Test","symbol":"TEST","uri":"","uri_hash":""}]'
j '.app_state.erc20.native_precompiles=["0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"] | .app_state.erc20.token_pairs=[{contract_owner:1,erc20_address:"0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE",denom:"atest",enabled:true}]'
j '.consensus.params.block.max_gas="30000000"'
j ".consensus.params.validator.pub_key_types=$TYPES"
for i in $(seq 0 $((N-1))); do
  evmd genesis add-genesis-account "$(evmd keys show "val$i" -a $KR --home "node$i")" 100000000000000000000000000atest --home node0 >/dev/null
done
pqload -genesis -n "$LOADKEYS" > /tmp/load-accounts.json
evmd genesis bulk-add-genesis-account /tmp/load-accounts.json --home node0 >/dev/null
mkdir -p node0/config/gentx
for i in $(seq 0 $((N-1))); do
  [ "$i" -gt 0 ] && cp "$G" "node$i/config/genesis.json"
  units=${STAKE[$i]:-1}
  evmd genesis gentx "val$i" "${units}000000000000000000000atest" $KR --chain-id $CHAIN --gas-prices 10000000atest \
    --ip "node$i" --home "node$i" --output-document "node0/config/gentx/gentx-$i.json" >/dev/null 2>&1
done
evmd genesis collect-gentxs --home node0 >/dev/null 2>&1
evmd genesis validate --home node0 >/dev/null
T=$((N+FULL))
for i in $(seq $N $((T-1))); do
  evmd init "full$i" --chain-id $CHAIN --default-denom atest --home "node$i" >/dev/null 2>&1
  echo full > "node$i/algo"
done
peers=""
for i in $(seq 0 $((T-1))); do
  peers="${peers:+$peers,}$(evmd comet show-node-id --home "node$i")@node$i:26656"
done
for i in $(seq 0 $((T-1))); do
  [ "$i" -gt 0 ] && cp "$G" "node$i/config/genesis.json"
  c=node$i/config/config.toml a=node$i/config/app.toml
  sed -i \
    -e 's#tcp://127.0.0.1:26657#tcp://0.0.0.0:26657#' \
    -e "s#^persistent_peers = .*#persistent_peers = \"$peers\"#" \
    -e 's#^allow_duplicate_ip = .*#allow_duplicate_ip = true#' \
    -e 's#^addr_book_strict = .*#addr_book_strict = false#' \
    -e 's#^prometheus = false#prometheus = true#' \
    -e 's#^type = "flood"#type = "app"#' \
    -e 's#^timeout_propose = .*#timeout_propose = "2s"#' \
    -e 's#^timeout_prevote = .*#timeout_prevote = "500ms"#' \
    -e 's#^timeout_precommit = .*#timeout_precommit = "500ms"#' \
    -e "s#^timeout_commit = .*#timeout_commit = \"${TIMEOUT_COMMIT:-1s}\"#" \
    "$c"
  sed -i \
    -e 's#127.0.0.1:8545#0.0.0.0:8545#' \
    -e 's#^minimum-gas-prices = .*#minimum-gas-prices = "0atest"#' \
    -e "s#^snapshot-interval = .*#snapshot-interval = ${SNAPSHOT_INTERVAL:-0}#" \
    "$a"
done
echo "init: $N validators ($MODE), $FULL full nodes, chain $CHAIN"
for i in $(seq 0 $((T-1))); do echo "  node$i $(cat "node$i/algo")"; done
