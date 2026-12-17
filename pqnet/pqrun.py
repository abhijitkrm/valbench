#!/usr/bin/env python3
"""pqrun: one measured run of the ML-DSA-65 consensus-key bench, in Docker.

  python3 -I pqrun.py N MODE MINUTES TPS LABEL

Fresh network (bash pqnet.sh clean + init N MODE + up), wait for height 5, send
TPS EVM transfers per second for MINUTES from a load container, then read every
block of the measured window, each container's CPU time and memory, and the
CometBFT counters. Checks along the way: every validator signed every commit,
all nodes agree on the final app hash, how many heights needed a second round.
Writes results/<LABEL>/: summary.json, blocks.tsv, load.log, node logs, machine.txt.
"""
import base64, json, os, re, shutil, statistics, subprocess, sys, time, urllib.request

N, MODE, MINUTES, TPS, LABEL = int(sys.argv[1]), sys.argv[2], float(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results", LABEL)
IMG = "pqnet:evm-v0.8.0"
SH = ["bash", os.path.join(HERE, "pqnet.sh")]


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


def rpc(i, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{26657 + 10 * i}{path}", timeout=15) as r:
        return json.load(r)["result"]


def p2p(i):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{26660 + 10 * i}/metrics", timeout=15) as r:
            t = r.read().decode()
    except Exception:
        return {}
    out = {}
    for m in re.finditer(r'cometbft_p2p_message_(send|receive)_bytes_total\{[^}]*message_type="(consensus_[^"]+)"\} (\S+)', t):
        out[m[1]] = out.get(m[1], 0) + float(m[3])
    return out


def cpu(i):
    r = sh("docker", "exec", f"pqnet-node{i}-1", "cat", "/sys/fs/cgroup/cpu.stat").stdout
    m = re.search(r"usage_usec (\d+)", r)
    return int(m[1]) / 1e6 if m else None


def mem_all():
    out = {}
    for line in sh("docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}").stdout.splitlines():
        m = re.match(r"pqnet-node(\d+)-1 ([\d.]+)(\w+)", line)
        if m:
            out[int(m[1])] = float(m[2]) * {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024}.get(m[3], 1)
    return out


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * (len(xs) - 1)))] if xs else None


def log(msg):
    print(f"pqrun {LABEL} {time.strftime('%H:%M:%S', time.gmtime())} UTC: {msg}", flush=True)


def main():
    if os.path.exists(RES):
        sys.exit(f"pqrun: {RES} exists")
    os.makedirs(RES)
    with open(os.path.join(RES, "machine.txt"), "w") as f:
        for c in (["uname", "-r"], ["nproc"], ["lscpu"], ["free", "-g"], ["docker", "version", "--format", "{{.Server.Version}}"]):
            try:
                f.write(f"$ {' '.join(c)}\n{subprocess.run(c, capture_output=True, text=True).stdout}\n")
            except FileNotFoundError:
                pass
        f.write(f"CPUS_PER_NODE={os.environ.get('CPUS_PER_NODE', '')} TIMEOUT_COMMIT={os.environ.get('TIMEOUT_COMMIT', '1s')}\n")
    sh(*SH, "clean")
    r = sh(*SH, "init", str(N), MODE)
    if r.returncode:
        sys.exit("pqrun: init failed\n" + r.stdout + r.stderr)
    log(f"{N} validators, {MODE}")
    if sh(*SH, "up").returncode:
        sys.exit("pqrun: docker compose up failed")
    try:
        for _ in range(150):
            time.sleep(2)
            try:
                if int(rpc(0, "/status")["sync_info"]["latest_block_height"]) >= 5:
                    break
            except Exception:
                pass
        else:
            raise SystemExit("pqrun: no blocks after 5 minutes")
        types = [rpc(i, "/status")["validator_info"]["pub_key"]["type"] for i in range(N)]
        h0 = int(rpc(0, "/status")["sync_info"]["latest_block_height"])
        c0, m0, t0 = [cpu(i) for i in range(N)], [p2p(i) for i in range(N)], time.time()
        log(f"chain running at height {h0}; load starts")
        urls = ",".join(f"http://node{i}:8545" for i in range(N))
        mem_max = {i: 0.0 for i in range(N)}
        with open(os.path.join(RES, "load.log"), "w") as lf:
            lp = subprocess.Popen(["docker", "run", "--rm", "--name", "pqnet-load", "--network", "pqnet_default", IMG,
                                   "pqload", "-n", os.environ.get("LOADKEYS", "1024"), "-rpc", urls, "-tps", str(TPS), "-dur", f"{int(MINUTES * 60)}s"],
                                  stdout=lf, stderr=subprocess.STDOUT)
            last = time.time()
            while lp.poll() is None:
                time.sleep(15)
                for i, v in mem_all().items():
                    mem_max[i] = max(mem_max.get(i, 0), v)
                if time.time() - last >= 120:
                    last = time.time()
                    try:
                        h = rpc(0, "/status")["sync_info"]["latest_block_height"]
                    except Exception as e:
                        h = f"unreachable ({e})"
                    log(f"height {h}, {int((time.time() - t0) / 60)} of {MINUTES:g} min")
        time.sleep(5)
        h1 = int(rpc(0, "/status")["sync_info"]["latest_block_height"])
        c1, m1, t1 = [cpu(i) for i in range(N)], [p2p(i) for i in range(N)], time.time()
        # The final app hash on every node (all must agree).
        hashes = set()
        for i in range(N):
            hashes.add(rpc(i, f"/block?height={h1}")["block"]["header"]["app_hash"])
        rows, ivals, sigbytes, rounds, missing = [], [], [], 0, 0
        prev = None
        for h in range(h0 + 1, h1 + 1):
            b = rpc(0, f"/block?height={h}")["block"]
            ts = b["header"]["time"]
            sec = time.mktime(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")) + float("0." + (ts[20:-1] or "0"))
            lc = b["last_commit"]
            signed = [s for s in lc["signatures"] if s.get("signature")]
            sb = sum(len(base64.b64decode(s["signature"])) for s in signed)
            rnd = int(lc.get("round", 0))
            rounds += rnd > 0
            missing += N - len(signed)
            ntx = len(b["data"]["txs"] or [])
            iv = sec - prev if prev is not None else None
            prev = sec
            if iv is not None:
                ivals.append(iv)
            sigbytes.append(sb)
            rows.append(f"{h}\t{ts}\t{'' if iv is None else round(iv, 4)}\t{ntx}\t{len(signed)}\t{sb}\t{rnd}\t{len(json.dumps(b))}")
        with open(os.path.join(RES, "blocks.tsv"), "w") as f:
            f.write("height\ttime\tinterval_s\ttxs\tcommit_signatures\tcommit_signature_bytes\tlast_commit_round\tblock_json_bytes\n")
            f.write("\n".join(rows) + "\n")
        blocks, wall = h1 - h0, t1 - t0
        nodes = []
        for i in range(N):
            c = (c1[i] - c0[i]) if c0[i] is not None and c1[i] is not None else None
            nodes.append({"node": i, "key": types[i],
                          "cpu_ms_per_block": round(c / blocks * 1000, 1) if c else None,
                          "cpu_cores_avg": round(c / wall, 3) if c else None,
                          "mem_max_mib": round(mem_max.get(i, 0)),
                          "consensus_bytes_sent_per_block": round((m1[i].get("send", 0) - m0[i].get("send", 0)) / blocks),
                          "consensus_bytes_received_per_block": round((m1[i].get("receive", 0) - m0[i].get("receive", 0)) / blocks)})
        ntx = sum(int(r.split("\t")[3]) for r in rows)
        load_tail = open(os.path.join(RES, "load.log")).read().strip().splitlines()
        s = {"label": LABEL, "validators": N, "mode": MODE, "keys": types, "minutes": MINUTES, "tps_target": TPS,
             "heights": [h0, h1], "blocks": blocks, "wall_s": round(wall, 1), "load": load_tail[-1] if load_tail else "",
             "txs": ntx, "txs_per_s": round(ntx / wall, 1),
             "block_interval_s": {"mean": round(statistics.mean(ivals), 4), "p50": round(pct(ivals, .5), 4),
                                  "p99": round(pct(ivals, .99), 4), "max": round(max(ivals), 4)},
             "commit_signature_bytes_per_block": {"mean": round(statistics.mean(sigbytes)), "max": max(sigbytes)},
             "checks": {"missing_commit_signatures": missing, "heights_after_round_0": rounds,
                        "app_hash_agrees": len(hashes) == 1},
             "nodes": nodes}
        json.dump(s, open(os.path.join(RES, "summary.json"), "w"), indent=1)
        log(f"done: {blocks} blocks, {s['txs_per_s']} tx/s, interval p50 {s['block_interval_s']['p50']} s p99 {s['block_interval_s']['p99']} s, "
            f"commit signatures {s['commit_signature_bytes_per_block']['mean']} B/block, checks {s['checks']}")
        for n_ in nodes:
            print(f"    node{n_['node']} {n_['key']}: {n_['cpu_ms_per_block']} ms CPU/block ({n_['cpu_cores_avg']} cores), "
                  f"{n_['mem_max_mib']} MiB, consensus sent {n_['consensus_bytes_sent_per_block']} B/block", flush=True)
    finally:
        for i in range(N):
            with open(os.path.join(RES, f"node{i}.log"), "w") as f:
                subprocess.run(["docker", "logs", f"pqnet-node{i}-1"], stdout=f, stderr=subprocess.STDOUT)
        sh(*SH, "down")


main()
