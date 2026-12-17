#!/usr/bin/env bash
# pqnet.sh — ML-DSA-65 consensus-key bench: a CometBFT network of upstream evmd
# (cosmos/evm v0.8.0) in Docker, one container per validator.
#
#   bash pqnet.sh build                         build the image (once, 5-15 min)
#   bash pqnet.sh init N MODE                   new network (Docker volume pqnet-data); MODE ed25519 | mldsa | mixed
#   bash pqnet.sh up | down | status | logs I   run / stop / show heights / one node's log
#   bash pqnet.sh run N MODE MINUTES TPS LABEL  one measured run (init + up + load + collect + down)
#   bash pqnet.sh series [MINUTES] [TPS]        the standard set of runs (see README.md)
#   bash pqnet.sh clean                         remove the containers and the node data volume
#
# Env: CPUS_PER_NODE=K  pin node I to CPUs I*K .. I*K+K-1 (default: no pinning)
#      TIMEOUT_COMMIT=1s, LOADKEYS=1024, FULLNODES, STAKES, SNAPSHOT_INTERVAL, PUBKEY_TYPES (see init.sh)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
IMG=pqnet:evm-v0.8.0
VOL=pqnet-data   # node data lives in a Docker volume (not a host folder: on Docker Desktop a shared folder is too slow)

need() { command -v "$1" >/dev/null || { echo "pqnet: needs $1" >&2; exit 1; }; }

compose_file() {
  local n=$1 k=${CPUS_PER_NODE:-}
  {
    echo "name: pqnet"
    echo "services:"
    for i in $(seq 0 $((n-1))); do
      echo "  node$i:"
      echo "    image: $IMG"
      echo "    hostname: node$i"
      echo "    working_dir: /tmp"
      echo "    command: [\"evmd\", \"start\", \"--home\", \"/net/node$i\", \"--chain-id\", \"pqbench-1\", \"--json-rpc.enable\", \"--log_level\", \"warn\"]"
      echo "    volumes: [\"$VOL:/net\"]"
      echo "    ports: [\"127.0.0.1:$((26657+10*i)):26657\", \"127.0.0.1:$((26660+10*i)):26660\", \"127.0.0.1:$((8545+10*i)):8545\"]"
      if [ -n "$k" ]; then echo "    cpuset: \"$((i*k))-$((i*k+k-1))\""; fi
      echo "    stop_grace_period: 20s"
    done
    echo "volumes:"
    echo "  $VOL:"
    echo "    external: true"
  } > "$HERE/compose.yml"
}

case ${1:-} in
  build)
    need docker
    docker build -t $IMG "$HERE"
    ;;
  init)
    need docker
    docker volume inspect $VOL >/dev/null 2>&1 && { echo "pqnet: volume $VOL exists; run 'bash pqnet.sh clean' first" >&2; exit 1; }
    docker volume create $VOL >/dev/null
    docker run --rm -e TIMEOUT_COMMIT -e LOADKEYS -e PUBKEY_TYPES -e FULLNODES -e STAKES -e SNAPSHOT_INTERVAL \
      -v "$VOL:/net" $IMG bash /kit/init.sh "$2" "$3"
    echo "$2 $3 ${FULLNODES:-0}" > "$HERE/net.txt"
    compose_file $(( $2 + ${FULLNODES:-0} ))
    ;;
  up)    docker compose -f "$HERE/compose.yml" up -d ;;
  down)  docker compose -f "$HERE/compose.yml" down -t 20 ;;
  logs)  docker logs "pqnet-node${2:-0}-1" 2>&1 | tail -${3:-50} ;;
  status)
    read -r n mode full < "$HERE/net.txt"
    for i in $(seq 0 $((n+${full:-0}-1))); do
      printf 'node%d ' "$i"
      curl -s "127.0.0.1:$((26657+10*i))/status" | jq -r '.result.sync_info.latest_block_height + " " + .result.validator_info.pub_key.type' 2>/dev/null || echo down
    done
    ;;
  run)
    need python3
    python3 -I "$HERE/pqrun.py" "$2" "$3" "$4" "$5" "$6"
    ;;
  series)
    M=${2:-30} T=${3:-200} D=$(date -u +%m%d-%H%M)
    for r in "4 ed25519" "4 mldsa" "4 mixed" "8 ed25519" "8 mldsa" "8 mixed"; do
      set -- $r
      echo "series: $1 validators $2, $M min at $T tx/s, start $(date -u +%H:%M:%S) UTC"
      python3 -I "$HERE/pqrun.py" "$1" "$2" "$M" "$T" "$D-$1-$2" || echo "series: run $1 $2 FAILED"
    done
    echo "series: done $(date -u +%H:%M:%S) UTC; results in $HERE/results/"
    ;;
  clean)
    [ -f "$HERE/compose.yml" ] && docker compose -f "$HERE/compose.yml" down -t 5 >/dev/null 2>&1 || true
    docker volume rm $VOL >/dev/null 2>&1 || true
    rm -f "$HERE/net.txt" "$HERE/compose.yml"
    ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
