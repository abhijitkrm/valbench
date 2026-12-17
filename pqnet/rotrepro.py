#!/usr/bin/env python3
"""rotrepro: validator consensus-key rotation (ed25519 -> ML-DSA-65) under EVM load.

  python3 -I rotrepro.py N PLAN LABEL      PLAN: one-by-one | together

Fresh network of N ed25519 validators (genesis allows ml_dsa_65), steady EVM
transfers from the load container. Each validator gets a new ML-DSA-65 key
(evmd init --consensus-key-algo ml_dsa_65 in a scratch home) and sends
MsgRotateConsPubKey; once the transaction is in a block (height H) the node is
stopped, its priv_validator_key.json replaced and the node started again.
  one-by-one  validators rotate one at a time, 25 blocks apart
  together    all rotation transactions are sent at once (same block if possible)
Then every block of the run is read: CometBFT result code of every transaction,
and for blocks H-2..H+5 the EVM receipt of every EVM transaction, the commit
signature sizes and the validator set key types.
Writes results/<LABEL>/: rotation.json, failed_txs.tsv, load.log, node logs.
"""
import base64, json, os, subprocess, sys, time, urllib.request

N, PLAN, LABEL = int(sys.argv[1]), sys.argv[2], sys.argv[3]
HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results", LABEL)
IMG, VOL, CHAIN = "pqnet:evm-v0.8.0", "pqnet-data", "pqbench-1"
SH = ["bash", os.path.join(HERE, "pqnet.sh")]
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yml")]
TPS = int(os.environ.get("TPS", "20"))


def sh(*a, check=False):
    r = subprocess.run(list(a), capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"rotrepro: {' '.join(a)} failed\n{r.stdout}{r.stderr}")
    return r


def get(i, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{26657 + 10 * i}{path}", timeout=15) as r:
        return json.load(r)["result"]


def anynode(path, avoid=()):
    for i in list(range(N - 1, -1, -1)):
        if i in avoid:
            continue
        try:
            return get(i, path)
        except Exception:
            pass
    raise RuntimeError(f"no node answers {path}")


def eth(method, params, avoid=()):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for i in list(range(N - 1, -1, -1)):
        if i in avoid:
            continue
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{8545 + 10 * i}", body, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.load(r).get("result")
        except Exception:
            pass
    raise RuntimeError(f"no node answers {method}")


def height(avoid=()):
    return int(anynode("/status", avoid)["sync_info"]["latest_block_height"])


def wait_height(h, avoid=(), limit=300):
    t = time.time()
    while time.time() - t < limit:
        try:
            if height(avoid) >= h:
                return
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit(f"rotrepro: height {h} not reached in {limit} s (chain halted?)")


def log(msg):
    print(f"rotrepro {LABEL} {time.strftime('%H:%M:%S', time.gmtime())} UTC: {msg}", flush=True)


def new_key(i):
    r = sh("docker", "run", "--rm", "-v", f"{VOL}:/net", IMG, "bash", "-c",
           f"evmd init rot{i} --chain-id {CHAIN} --consensus-key-algo ml_dsa_65 --home /net/rot{i} >/dev/null 2>&1 && "
           f"evmd comet show-validator --home /net/rot{i}", check=True)
    return r.stdout.strip().splitlines()[-1]


def send_rotation(i, pk):
    r = sh("docker", "exec", f"pqnet-node{i}-1", "evmd", "tx", "staking", "rotate-cons-pub-key", pk,
           "--from", f"val{i}", "--keyring-backend", "test", "--home", f"/net/node{i}", "--chain-id", CHAIN,
           "--gas", "500000", "--gas-prices", "1000000000atest", "-y", "-o", "json")
    try:
        out = json.loads(r.stdout)
    except Exception:
        raise SystemExit(f"rotrepro: rotation tx for node{i} failed\n{r.stdout}{r.stderr}")
    if out.get("code"):
        raise SystemExit(f"rotrepro: rotation tx for node{i} rejected: {out}")
    return out["txhash"]


def tx_height(txhash, avoid=()):
    for _ in range(60):
        try:
            t = anynode(f"/tx?hash=0x{txhash}", avoid)
            return int(t["height"]), t["tx_result"]
        except Exception:
            time.sleep(1)
    raise SystemExit(f"rotrepro: rotation tx {txhash} not in a block after 60 s")


def swap(nodes, no_empty=False):
    sh(*COMPOSE, "stop", "-t", "20", *[f"node{i}" for i in nodes], check=True)
    cmd = " && ".join(f"cp /net/rot{i}/config/priv_validator_key.json /net/node{i}/config/priv_validator_key.json" for i in nodes)
    if no_empty:
        # Restarted nodes have empty mempools; without this, H+2 is an empty block and tests nothing.
        cmd += " && " + " && ".join(f"sed -i 's#^create_empty_blocks = .*#create_empty_blocks = false#' /net/node{i}/config/config.toml" for i in nodes)
    sh("docker", "run", "--rm", "-v", f"{VOL}:/net", IMG, "bash", "-c", cmd, check=True)
    sh(*COMPOSE, "start", *[f"node{i}" for i in nodes], check=True)


def block_view(h):
    """Per height: txs, their CometBFT codes, EVM receipts, commit signature sizes, validator key types."""
    b = anynode(f"/block?height={h}")["block"]
    br = anynode(f"/block_results?height={h}")
    res = br.get("txs_results") or []
    eb = eth("eth_getBlockByNumber", [hex(h), False]) or {}
    hashes = eb.get("transactions") or []
    receipts = {"ok": 0, "status0": 0, "missing": 0}
    for x in hashes:
        rc = eth("eth_getTransactionReceipt", [x])
        if rc is None:
            receipts["missing"] += 1
        elif rc.get("status") == "0x1":
            receipts["ok"] += 1
        else:
            receipts["status0"] += 1
    nxt = anynode(f"/block?height={h + 1}")["block"]["last_commit"]["signatures"]
    vals = anynode(f"/validators?height={h}&per_page=100")["validators"]
    return {"height": h, "proposer": b["header"]["proposer_address"], "txs": len(b["data"]["txs"] or []),
            "tx_codes": [r.get("code", 0) for r in res],
            "evm_txs": len(hashes), "evm_receipts": receipts,
            "commit_sig_bytes": [len(base64.b64decode(s["signature"])) if s.get("signature") else 0 for s in nxt],
            "validator_key_types": sorted(v["pub_key"]["type"] for v in vals)}


def main():
    if os.path.exists(RES):
        sys.exit(f"rotrepro: {RES} exists")
    os.makedirs(RES)
    sh(*SH, "clean")
    sh(*SH, "init", str(N), "ed25519", check=True)
    sh(*SH, "up", check=True)
    load = None
    rot = []
    try:
        wait_height(5)
        keys = {i: new_key(i) for i in range(N)}
        log(f"{N} ed25519 validators running; new ML-DSA-65 keys made; load {TPS} tx/s starts")
        urls = ",".join(f"http://node{i}:8545" for i in range(N - 1, -1, -1))
        lf = open(os.path.join(RES, "load.log"), "w")
        load = subprocess.Popen(["docker", "run", "--rm", "--name", "pqnet-load", "--network", "pqnet_default", IMG,
                                 "pqload", "-n", "1024", "-rpc", urls, "-tps", str(TPS), "-dur", "3600s"],
                                stdout=lf, stderr=subprocess.STDOUT)
        start = height() + 1
        wait_height(start + 20)
        if PLAN == "one-by-one":
            for i in range(N):
                txh = send_rotation(i, keys[i])
                h, r = tx_height(txh)
                # H+1 is still signed with the old key: swap after it is committed, before H+2.
                wait_height(h + 1)
                log(f"node{i} rotation in block {h} (code {r.get('code', 0)}); H+1 committed, swapping its key")
                swap([i])
                rot.append({"node": i, "height": h, "code": r.get("code", 0), "log": r.get("log", "")[:300]})
                wait_height(h + 25, avoid=(i,) if N > 1 else ())
        elif PLAN == "together":
            hashes = {i: send_rotation(i, keys[i]) for i in range(N)}
            for i, txh in hashes.items():
                h, r = tx_height(txh)
                rot.append({"node": i, "height": h, "code": r.get("code", 0), "log": r.get("log", "")[:300]})
            log("rotations in blocks " + ", ".join(f"node{x['node']}={x['height']}" for x in rot) + "; swapping all keys")
            wait_height(max(x["height"] for x in rot) + 1)
            swap(list(range(N)), no_empty=os.environ.get("NO_EMPTY") == "1")
            wait_height(max(x["height"] for x in rot) + 25, limit=600)
        else:
            sys.exit("rotrepro: PLAN one-by-one | together")
        end = height() - 2
        sh("docker", "stop", "-t", "5", "pqnet-load")
        load.wait(timeout=60)
        load = None
        # Every block of the run: which transactions failed, and why.
        failed = []
        for h in range(start, end + 1):
            br = anynode(f"/block_results?height={h}")
            for k, r in enumerate(br.get("txs_results") or []):
                if r.get("code", 0):
                    failed.append((h, k, r.get("code"), r.get("codespace", ""), (r.get("log") or "").replace("\t", " ")[:300]))
        with open(os.path.join(RES, "failed_txs.tsv"), "w") as f:
            f.write("height\tindex\tcode\tcodespace\tlog\n")
            for x in failed:
                f.write("\t".join(map(str, x)) + "\n")
        windows = {}
        for x in rot:
            hs = sorted({x["height"] + d for d in range(-2, 6)})
            windows[f"node{x['node']}"] = [block_view(h) for h in hs if h <= end]
        by_h = {}
        for h, *_ in failed:
            by_h[h] = by_h.get(h, 0) + 1
        s = {"label": LABEL, "validators": N, "plan": PLAN, "tps": TPS, "heights": [start, end],
             "rotations": rot, "failed_tx_total": len(failed), "failed_by_height": by_h,
             "failed_offsets_from_rotation": {f"node{x['node']}": {str(h - x['height']): c for h, c in by_h.items() if -3 <= h - x['height'] <= 6} for x in rot},
             "final_validator_key_types": sorted(v["pub_key"]["type"] for v in anynode("/validators?per_page=100")["validators"]),
             "windows": windows}
        json.dump(s, open(os.path.join(RES, "rotation.json"), "w"), indent=1)
        log(f"done: blocks {start}..{end}, failed transactions {len(failed)} at heights {by_h}")
        for x in rot:
            key = "node%d" % x["node"]
            log(f"  {key} rotated at {x['height']}: failures by offset {s['failed_offsets_from_rotation'][key]}")
            for w in windows[key]:
                print(f"    h{w['height']} (H{w['height'] - x['height']:+d}) txs {w['txs']} codes!=0 {sum(1 for c in w['tx_codes'] if c)} "
                      f"evm {w['evm_txs']} receipts {w['evm_receipts']} sigs {w['commit_sig_bytes']} keys {w['validator_key_types']}", flush=True)
    finally:
        if load is not None:
            sh("docker", "rm", "-f", "pqnet-load")
        for i in range(N):
            with open(os.path.join(RES, f"node{i}.log"), "w") as f:
                subprocess.run(["docker", "logs", f"pqnet-node{i}-1"], stdout=f, stderr=subprocess.STDOUT)
        json.dump(rot, open(os.path.join(RES, "rotations.json"), "w"))
        sh(*SH, "down")


main()
