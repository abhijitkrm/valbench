# pqnet — ML-DSA-65 consensus keys, block production bench (Docker)

A real CometBFT network of upstream **cosmos/evm v0.8.0** `evmd` (CometBFT v0.40.1,
Cosmos SDK v0.55.2), one Docker container per validator, producing blocks under a
steady load of EVM transfers. It compares validator consensus keys:

| Mode | Validators' consensus keys |
|---|---|
| `ed25519` | all ed25519 (today) |
| `mldsa` | all ML-DSA-65 |
| `mixed` | first half ML-DSA-65, rest ed25519 (a chain part way through migrating) |

Nothing is patched: the image builds upstream's code at commit `64247991` and uses
only the standard settings (`evmd init --consensus-key-algo ml_dsa_65`, and the
genesis consensus parameter `validator.pub_key_types = ["ed25519","ml_dsa_65"]`).

## Before you start

- **Do not run this on a machine that is signing for a live network.** It starts 4
  to 8 extra nodes that use CPU, memory and disk.
- Needs: Linux x86_64, **Docker Engine 24 or later with the compose plugin**, `git`,
  `python3` (3.8+), `curl`, `jq`, and internet access to github.com,
  proxy.golang.org, deb.debian.org and Docker Hub (only for the build).
- Resources: about 1.5 GB of memory per validator under load; node data lives in
  the Docker volume `pqnet-data` (in Docker's storage, usually /var/lib/docker), a
  few GB per hour of running; the image is about 470 MB.
- Ports: only on 127.0.0.1 — 26657, 26667, … (CometBFT RPC), 26660, 26670, …
  (metrics), 8545, 8555, … (EVM JSON-RPC); ten apart per node, up to 8 nodes.
  Nothing listens on the public interface.

Check:

```
docker version --format '{{.Server.Version}}'     # 24 or later
docker compose version                           # v2 or later
python3 --version; jq --version; curl --version | head -1
nproc; free -g; df -h .
```

If `docker` says "permission denied", either prefix every command below with `sudo`
or add your user to the docker group (`sudo usermod -aG docker $USER`, then log out
and in). If Docker is not installed: `curl -fsSL https://get.docker.com | sudo sh`
(Docker's own installer; needs root).

## Step by step

1. **Open a session that survives a dropped SSH connection.**
   ```
   tmux new -s pqnet          # later: tmux attach -t pqnet
   ```
2. **Get the kit.**
   ```
   git clone https://github.com/abhijitkrm/valbench.git     # or, if you have it: cd valbench && git pull
   cd valbench/pqnet
   ```
3. **Build the image** (5 to 15 minutes; downloads Go modules once):
   ```
   bash pqnet.sh build
   docker images pqnet          # pqnet  evm-v0.8.0  ~470MB
   ```
4. **Smoke test, 1 minute** (4 validators, mixed keys, 50 transfers per second):
   ```
   bash pqnet.sh run 4 mixed 1 50 smoke-1
   ```
   It should end with a line like
   `done: 56 blocks, 40 tx/s, interval p50 1.3 s … checks {'missing_commit_signatures': 0, 'heights_after_round_0': 0, 'app_hash_agrees': True}`
   and one line per node. If it says "no blocks after 5 minutes", see Troubleshooting.
5. **The full series** — six runs (4 and 8 validators × the three modes), each the
   given number of minutes at the given load. On the validator machine use 60 minutes
   and pin each validator to its own 8 CPUs, as if each were a separate machine:
   ```
   CPUS_PER_NODE=8 bash pqnet.sh series 60 200 2>&1 | tee results/series.log
   ```
   About 6.5 hours. Progress is printed every 2 minutes. `CPUS_PER_NODE=8` needs at
   least 64 CPUs (8 validators × 8); on a smaller machine leave it out.
   To run one case only: `bash pqnet.sh run 8 mldsa 60 200 my-label`.
6. **Send the results back.**
   ```
   cd ..                                   # the valbench folder
   tar -czf results/pqnet-$(date -u +%Y%m%d-%H%M).tar.gz -C pqnet/results .
   git add results/pqnet-*.tar.gz && git commit -m "pqnet results" && git push
   ```
7. **Clean up.**
   ```
   cd pqnet && bash pqnet.sh clean
   docker image rm pqnet:evm-v0.8.0 && docker builder prune -f      # optional
   ```

## What a run measures

`results/<label>/summary.json`, per run:

- **blocks, txs_per_s** — blocks made and transfers included per second.
- **block_interval_s** — mean, p50, p99 and max time between blocks (target about
  1.3 s: `timeout_commit` 1 s plus the round).
- **commit_signature_bytes_per_block** — bytes of validator signatures in each
  block's commit (64 per ed25519 validator, 3,309 per ML-DSA-65 validator).
- **checks** — `missing_commit_signatures` (a validator that did not sign a commit),
  `heights_after_round_0` (heights that needed a second round), `app_hash_agrees`
  (all nodes ended on the same state). Healthy: 0, 0, true.
- **nodes** — per validator: CPU milliseconds per block and average cores used,
  peak memory, consensus bytes sent and received per block.

`blocks.tsv` has one row per block; `node<i>.log` the node logs; `load.log` the load
generator; `machine.txt` the CPU, memory and Docker version (no host name or address).

## Troubleshooting

- **No blocks after 5 minutes:** `bash pqnet.sh logs 0` shows node 0's last log
  lines. `docker ps` lists the containers. Port in use: something else listens on
  26657/8545 — stop it or run on another machine.
- **Stop everything now:** `bash pqnet.sh clean` (stops the containers and deletes the `pqnet-data` volume).
- **A run was interrupted:** its folder in `results/` is incomplete; delete it and
  run again (a label can be used once).

## Choosing the load

Pick a rate the network carries with every key type for the whole run, so the
comparison measures the keys and not an overloaded machine. The load generator
logs `sent` and `included` (in blocks) every 10 s; if `included` falls behind or
`waiting` grows, the chain is not keeping up. Upstream evmd's own cost per node
grows as the chain grows (state database compaction, garbage collection), so a rate
that looks fine for 5 minutes can fail at 10: judge on a run of 20 minutes or more.
On the laptop (8 CPUs shared by all validators) 4 validators held 100 transfers per
second for about 7 minutes and then saturated the CPUs; the laptop series uses 50
(4 validators) and 25 (8 validators). With 8 CPUs per validator, start at 200 and
raise it only if every run stays healthy.

## Laptop reference (Apple M1 Pro, Docker Desktop 8 CPUs, 1-minute smoke)

4 validators, mixed: 1.32 s blocks, every height in round 0, commit signatures
6,746 B per block (2 × 3,309 + 2 × 64), about 0.26 cores and 250 MiB per node,
ML-DSA-65 nodes sending 58-64 KB of consensus traffic per block against 46-49 KB
for ed25519 nodes.
