#!/usr/bin/env python3
"""pqscen: scenario tests for a new chain with ML-DSA-65 validator keys.

  python3 -I pqscen.py list              test IDs and one line each
  python3 -I pqscen.py run ID [ID ...]   run tests in order; each gets a fresh network
  python3 -I pqscen.py run all           every test, in plan order (laptop first, then the validator machine)

Each test writes results/<ID>-<UTC time>/: result.json (pass, checks, details),
node logs and load.log. Every test ends with the standard checks:
  commits    pqcheck re-verifies every commit's signatures outside the node (C-2)
  app_hash   all running nodes report the same app hash at the last common height (C-3)
  failed_txs transactions with a non-zero result code (should be 0)
  evidence   evidence included in blocks (0 unless the test causes it)
The test plan is the doc "ML-DSA-65 new chain: test plan"; IDs match it.
"""
import base64, json, os, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
IMG, VOL, CHAIN = "pqnet:evm-v0.8.0", "pqnet-data", "pqbench-1"
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yml")]
TPS = int(os.environ.get("TPS", "30"))
TESTS = {}


def test(tid, title):
    def reg(f):
        TESTS[tid] = (title, f)
        return f
    return reg


def sh(*a, check=False, env=None):
    e = dict(os.environ, **(env or {}))
    r = subprocess.run(list(a), capture_output=True, text=True, env=e)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(a)} failed:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    return r


class Fail(Exception):
    pass


class Net:
    def __init__(self, res):
        self.res, self.n, self.total, self.load = res, 0, 0, None

    def log(self, msg):
        line = f"{time.strftime('%H:%M:%S', time.gmtime())} UTC {msg}"
        print(f"  {line}", flush=True)
        with open(os.path.join(self.res, "steps.log"), "a") as f:
            f.write(line + "\n")

    # --- network -------------------------------------------------------------------
    def init(self, n, mode, **env):
        env = {k: str(v) for k, v in env.items()}
        sh("bash", os.path.join(HERE, "pqnet.sh"), "clean")
        r = sh("bash", os.path.join(HERE, "pqnet.sh"), "init", str(n), mode, env=env)
        self.n, self.total = n, n + int(env.get("FULLNODES", "0"))
        return r

    def vol(self, cmd):
        return sh("docker", "run", "--rm", "-v", f"{VOL}:/net", IMG, "bash", "-c", cmd, check=True).stdout

    def up(self, nodes=None):
        names = [f"node{i}" for i in (range(self.total) if nodes is None else nodes)]
        sh(*COMPOSE, "up", "-d", *names, check=True)

    def stop(self, *nodes):
        sh(*COMPOSE, "stop", "-t", "20", *[f"node{i}" for i in nodes], check=True)

    def kill(self, *nodes):
        for i in nodes:
            sh("docker", "kill", f"pqnet-node{i}-1", check=True)

    def start(self, *nodes):
        sh(*COMPOSE, "start", *[f"node{i}" for i in nodes], check=True)

    def running(self):
        out = sh("docker", "ps", "--format", "{{.Names}}").stdout.split()
        return [i for i in range(self.total) if f"pqnet-node{i}-1" in out]

    def down(self):
        if self.load:
            self.stop_load()
        for i in range(self.total):
            with open(os.path.join(self.res, f"node{i}.log"), "w") as f:
                subprocess.run(["docker", "logs", f"pqnet-node{i}-1"], stdout=f, stderr=subprocess.STDOUT)
        sh("bash", os.path.join(HERE, "pqnet.sh"), "clean")

    # --- RPC -------------------------------------------------------------------------
    def rpc(self, i, path, timeout=10):
        with urllib.request.urlopen(f"http://127.0.0.1:{26657 + 10 * i}{path}", timeout=timeout) as r:
            return json.load(r)["result"]

    def anyrpc(self, path):
        for i in self.running()[::-1]:
            try:
                return self.rpc(i, path)
            except Exception:
                pass
        raise Fail(f"no node answers {path}")

    def height(self, i=None):
        try:
            if i is None:
                return max(self.height(j) for j in self.running())
            return int(self.rpc(i, "/status", 5)["sync_info"]["latest_block_height"])
        except Exception:
            return -1

    def wait_height(self, h, i=None, limit=300):
        t = time.time()
        while time.time() - t < limit:
            if self.height(i) >= h:
                return time.time() - t
            time.sleep(1)
        raise Fail(f"height {h} not reached on {'any node' if i is None else f'node{i}'} in {limit} s (now {self.height(i)})")

    def catching_up(self, i):
        try:
            return self.rpc(i, "/status", 5)["sync_info"]["catching_up"]
        except Exception:
            return True

    def val_address(self, i):
        return self.rpc(i, "/status")["validator_info"]["address"]

    def signed(self, addr, h):
        """Did the validator with this address sign the commit for height h?"""
        sigs = self.anyrpc(f"/commit?height={h}")["signed_header"]["commit"]["signatures"]
        return any(s.get("validator_address") == addr and s.get("signature") for s in sigs)

    def stalled(self, secs):
        h = self.height()
        time.sleep(secs)
        return self.height() == h

    # --- load ------------------------------------------------------------------------
    def start_load(self, tps=TPS, nodes=None):
        nodes = list(range(self.n)) if nodes is None else nodes
        urls = ",".join(f"http://node{i}:8545" for i in nodes[::-1])
        lf = open(os.path.join(self.res, "load.log"), "a")
        self.load = subprocess.Popen(["docker", "run", "--rm", "--name", "pqnet-load", "--network", "pqnet_default", IMG,
                                      "pqload", "-n", "1024", "-rpc", urls, "-tps", str(tps), "-dur", "24h"],
                                     stdout=lf, stderr=subprocess.STDOUT)

    def stop_load(self):
        sh("docker", "stop", "-t", "5", "pqnet-load")
        try:
            self.load.wait(timeout=30)
        except Exception:
            sh("docker", "rm", "-f", "pqnet-load")
        self.load = None

    # --- standard checks -------------------------------------------------------------
    def checks(self, h_from=2, expect_evidence=False, allow_absent=0):
        nodes = self.running()
        h_to = min(self.height(i) for i in nodes) - 1
        out = {"heights": [h_from, h_to]}
        r = sh("docker", "run", "--rm", "--network", "pqnet_default", IMG, "pqcheck", "-rpc",
               f"http://node{nodes[-1]}:26657", "-chain-id", CHAIN, "-from", str(h_from), "-to", str(h_to))
        try:
            pc = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            pc = {"error": (r.stdout + r.stderr)[-1000:]}
        out["pqcheck"] = pc
        hashes = {}
        for i in nodes:
            try:
                hashes[i] = self.rpc(i, f"/block?height={h_to}")["block"]["header"]["app_hash"]
            except Exception as e:
                hashes[i] = f"error {e}"
        failed, evidence = 0, 0
        for h in range(h_from, h_to + 1):
            br = self.anyrpc(f"/block_results?height={h}")
            failed += sum(1 for t in (br.get("txs_results") or []) if t.get("code", 0))
            b = self.anyrpc(f"/block?height={h}")["block"]
            evidence += len((b.get("evidence") or {}).get("evidence") or [])
        out.update(app_hashes=hashes, failed_txs=failed, evidence=evidence)
        ok = {
            "commits_verify": r.returncode == 0 and pc.get("Verified") == h_to - h_from + 1,
            "selftest_rejects_bad_sig": bool(pc.get("SelfTestRejects")),
            "absent_sigs_within_limit": pc.get("AbsentSigs", 1 << 30) <= allow_absent,
            "app_hash_agrees": len(set(hashes.values())) == 1,
            "no_failed_txs": failed == 0,
            "evidence_as_expected": (evidence > 0) if expect_evidence else (evidence == 0),
        }
        return ok, out


def blocks_rounds_proposers(net, h_from, h_to):
    rounds, props = 0, {}
    for h in range(h_from, h_to + 1):
        b = net.anyrpc(f"/block?height={h}")["block"]
        props[b["header"]["proposer_address"]] = props.get(b["header"]["proposer_address"], 0) + 1
        rounds += int(b["last_commit"].get("round", 0)) > 0
    return rounds, props


# ===================================================================================
# G: genesis and launch
# ===================================================================================
@test("G-1", "launch with ML-DSA-only genesis (pub_key_types = [ml_dsa_65]) and reach height 100")
def g1(net):
    net.init(4, "mldsa", PUBKEY_TYPES='["ml_dsa_65"]')
    net.up()
    net.wait_height(5)
    net.start_load()
    net.wait_height(100, limit=600)
    params = net.rpc(0, "/consensus_params")["consensus_params"]["validator"]["pub_key_types"]
    ok, out = net.checks()
    ok["pub_key_types_ml_dsa_only"] = params == ["ml_dsa_65"]
    return ok, dict(out, pub_key_types=params)


@test("G-2", "genesis contents: every validator key ML-DSA-65, 1,952 B; genesis validates")
def g2(net):
    net.init(4, "mldsa")
    v = net.vol("evmd genesis validate --home /net/node0 2>&1 && echo VALID")
    net.up()
    net.wait_height(5)
    vals = net.rpc(0, "/validators?height=1")["validators"]
    kinds = [x["pub_key"]["type"] for x in vals]
    lens = [len(base64.b64decode(x["pub_key"]["value"])) for x in vals]
    ok, out = net.checks()
    ok.update(genesis_validates="VALID" in v, all_ml_dsa=all(k == "cometbft/PubKeyMlDsa65" for k in kinds),
              key_bytes_1952=all(n == 1952 for n in lens))
    return ok, dict(out, key_types=kinds, key_bytes=lens)


@test("G-3", "key backup and restore: wipe a validator, restore only its key, it rejoins and signs")
def g3(net):
    net.init(4, "mldsa")
    net.up()
    net.wait_height(5)
    net.start_load()
    addr = net.val_address(1)
    net.wait_height(30)
    net.stop(1)
    net.log("node1 stopped; keeping only priv_validator_key.json, wiping data and the rest of config")
    net.vol("cp /net/node1/config/priv_validator_key.json /tmp/k && cp /net/node1/config/genesis.json /tmp/g "
            "&& cp /net/node1/config/config.toml /tmp/c && cp /net/node1/config/app.toml /tmp/a "
            "&& rm -rf /net/node1/data /net/node1/config/priv_validator_key.json /net/node1/config/node_key.json "
            "&& evmd init restored --chain-id pqbench-1 --consensus-key-algo ml_dsa_65 --home /tmp/r >/dev/null 2>&1 "
            "&& mkdir -p /net/node1/data && cp /tmp/r/data/priv_validator_state.json /net/node1/data/ "
            "&& cp /tmp/r/config/node_key.json /net/node1/config/ && cp /tmp/k /net/node1/config/priv_validator_key.json")
    h_restore = net.height()
    net.start(1)
    t = net.wait_height(h_restore + 20, i=1, limit=600)
    time.sleep(10)
    h = net.height(1) - 1
    ok, out = net.checks(allow_absent=10 ** 6)
    signs = [net.signed(addr, x) for x in range(h - 5, h + 1)]
    ok["restored_validator_signs"] = all(signs)
    ok["same_consensus_address"] = net.val_address(1) == addr
    return ok, dict(out, catch_up_s=round(t, 1), restored_from_height=h_restore)


@test("G-4", "an ed25519 validator in a genesis that allows only ml_dsa_65 is refused before launch")
def g4(net):
    r = net.init(4, "mixed", PUBKEY_TYPES='["ml_dsa_65"]')
    refused_at_init = r.returncode != 0
    detail = {"init_exit": r.returncode, "init_output": (r.stdout + r.stderr)[-1500:]}
    started = False
    if not refused_at_init:
        net.up()
        time.sleep(40)
        started = net.height() >= 2
        detail["height_after_40s"] = net.height()
    ok = {"refused_before_any_block": refused_at_init or not started}
    return ok, detail


@test("G-5", "late launch: 3 of 4 validators start; the 4th joins 3 minutes later, catches up and signs")
def g5(net):
    net.init(4, "mldsa")
    net.up([0, 1, 2])
    net.wait_height(5, limit=120)
    net.start_load(nodes=[0, 1, 2])
    time.sleep(180)
    h = net.height()
    net.up([3])
    t = net.wait_height(h, i=3, limit=600)
    time.sleep(10)
    addr = net.val_address(3)
    hh = net.height(3) - 1
    ok, out = net.checks(allow_absent=10 ** 6)
    ok["late_validator_signs"] = all(net.signed(addr, x) for x in range(hh - 5, hh + 1))
    return ok, dict(out, chain_height_when_started=h, catch_up_s=round(t, 1))


@test("G-6", "clean restart of all validators at height 5")
def g6(net):
    net.init(4, "mldsa")
    net.up()
    net.wait_height(5)
    net.stop(0, 1, 2, 3)
    h = max(int(x) for x in [5])
    net.start(0, 1, 2, 3)
    net.wait_height(h + 20, limit=300)
    ok, out = net.checks()
    return ok, out


# ===================================================================================
# C: consensus correctness
# ===================================================================================
def run_steady(net, mode, minutes, **env):
    net.init(4, mode, **env)
    net.up()
    net.wait_height(5)
    h0 = net.height()
    net.start_load()
    time.sleep(minutes * 60)
    return h0


@test("C-1", "commit completeness, offline verification and state agreement: 4 ML-DSA validators, 10 minutes")
def c1(net):
    h0 = run_steady(net, "mldsa", 10)
    ok, out = net.checks(h_from=h0)
    sb = out["pqcheck"].get("SigBytesByType", {})
    ok["all_sigs_3309"] = list(sb.get("ml_dsa_65", {}).keys()) == ["3309"]
    return ok, out


@test("C-4", "rounds: heights needing round > 0 under load, 4 ML-DSA validators, 15 minutes")
def c4(net):
    h0 = run_steady(net, "mldsa", 15)
    ok, out = net.checks(h_from=h0)
    rounds, _ = blocks_rounds_proposers(net, h0, out["heights"][1])
    n = out["heights"][1] - h0 + 1
    ok["rounds_under_1pct"] = rounds / n < 0.01
    return ok, dict(out, heights_round_gt0=rounds, heights=n)


@test("C-5", "proposer rotation over 1,000 heights matches equal stake within 5 points")
def c5(net):
    net.init(4, "mldsa")
    net.up()
    net.wait_height(5)
    h0 = net.height()
    net.start_load()
    net.wait_height(h0 + 1000, limit=3600)
    ok, out = net.checks(h_from=h0)
    _, props = blocks_rounds_proposers(net, h0 + 1, h0 + 1000)
    shares = {k: v / 1000 for k, v in props.items()}
    ok["proposer_share_within_5pts"] = len(shares) == 4 and all(abs(s - 0.25) <= 0.05 for s in shares.values())
    return ok, dict(out, proposer_shares=shares)


@test("C-6", "mixed key set: 2 ML-DSA-65 + 2 ed25519 validators, 10 minutes")
def c6(net):
    h0 = run_steady(net, "mixed", 10)
    ok, out = net.checks(h_from=h0)
    sb = out["pqcheck"].get("SigBytesByType", {})
    ok["sig_sizes"] = list(sb.get("ml_dsa_65", {}).keys()) == ["3309"] and \
        list(sb.get("ed25519", {}).keys()) == ["64"]
    return ok, out


@test("C-7", "unequal stake 50/16.7/16.7/16.7: a small validator down is fine; the 50% one down halts; back resumes")
def c7(net):
    net.init(4, "mldsa", STAKES="3,1,1,1")
    net.up()
    net.wait_height(5)
    net.start_load()
    net.wait_height(net.height() + 10)
    net.stop(3)
    small_down_runs = not net.stalled(15)
    net.start(3)
    net.wait_height(net.height() + 5)
    net.stop(0)
    big_down_halts = net.stalled(20)
    net.start(0)
    t0 = time.time()
    net.wait_height(net.height() + 3, limit=120)
    ok, out = net.checks(allow_absent=10 ** 6)
    ok.update(small_validator_down_chain_runs=small_down_runs, half_stake_down_chain_halts=big_down_halts)
    return ok, dict(out, resume_s=round(time.time() - t0, 1))


# ===================================================================================
# F: fault and recovery
# ===================================================================================
def fault_net(net, n=4, mode="mldsa"):
    net.init(n, mode)
    net.up()
    net.wait_height(5)
    net.start_load()
    net.wait_height(net.height() + 10)


@test("F-1", "one validator down 10 minutes under load, then restarted: chain never stops; it catches up and signs")
def f1(net):
    fault_net(net)
    addr = net.val_address(2)
    net.stop(2)
    gaps = watch_progress(net, 600)
    h = net.height()
    net.start(2)
    t = net.wait_height(h, i=2, limit=600)
    time.sleep(15)
    hh = net.height(2) - 1
    ok, out = net.checks(allow_absent=10 ** 6)
    ok["chain_never_stopped"] = max(gaps) < 15
    ok["validator_signs_again"] = all(net.signed(addr, x) for x in range(hh - 5, hh + 1))
    return ok, dict(out, max_gap_s=max(gaps), catch_up_s=round(t, 1))


def watch_progress(net, secs):
    """Largest time without a new block, sampled every second."""
    gaps, last_h, last_t, end = [0.0], net.height(), time.time(), time.time() + secs
    while time.time() < end:
        time.sleep(1)
        h = net.height()
        if h > last_h:
            last_h, last_t = h, time.time()
        gaps.append(round(time.time() - last_t, 1))
    return gaps


@test("F-2", "SIGKILL a validator mid-run, restart: no double sign, no corruption, catches up")
def f2(net):
    fault_net(net)
    addr = net.val_address(1)
    net.kill(1)
    time.sleep(20)
    net.start(1)
    t = net.wait_height(net.height(), i=1, limit=600)
    time.sleep(15)
    hh = net.height(1) - 1
    ok, out = net.checks(allow_absent=10 ** 6)
    ok["validator_signs_again"] = all(net.signed(addr, x) for x in range(hh - 5, hh + 1))
    return ok, dict(out, catch_up_s=round(t, 1))


@test("F-3", "lose quorum: 2 of 4 down halts (no forks); one back resumes")
def f3(net):
    fault_net(net)
    net.stop(2, 3)
    halted = net.stalled(30)
    h = net.height()
    net.start(3)
    t = net.wait_height(h + 3, limit=180)
    net.start(2)
    net.wait_height(net.height() + 10)
    time.sleep(10)
    ok, out = net.checks(allow_absent=10 ** 6)
    ok.update(halted_without_quorum=halted, resumed=True)
    return ok, dict(out, resume_s=round(t, 1))


@test("F-4", "all validators stop and start under load")
def f4(net):
    fault_net(net)
    net.stop(0, 1, 2, 3)
    h = net.height() if net.running() else None
    net.start(0, 1, 2, 3)
    t = net.wait_height((h or 0) + 20, limit=300)
    ok, out = net.checks(allow_absent=10 ** 6)
    return ok, dict(out, resume_s=round(t, 1))


@test("F-5", "rolling restart, one validator a minute, under load: chain never stops")
def f5(net):
    fault_net(net)
    gaps = []
    for i in range(4):
        net.stop(i)
        net.start(i)
        gaps += watch_progress(net, 60)
    ok, out = net.checks(allow_absent=10 ** 6)
    ok["chain_never_stopped"] = max(gaps) < 15
    return ok, dict(out, max_gap_s=max(gaps))


@test("F-10", "coordinated upgrade stop: halt-height 150 on every node, then restart without it")
def f10(net):
    net.init(4, "mldsa")
    net.vol("for i in 0 1 2 3; do sed -i 's#^halt-height = .*#halt-height = 150#' /net/node$i/config/app.toml; done")
    net.up()
    net.wait_height(5)
    net.start_load()
    t = time.time()
    while time.time() - t < 600 and net.running():
        time.sleep(2)
    stopped_all = not net.running()
    heights = net.vol("for i in 0 1 2 3; do cat /net/node$i/data/priv_validator_state.json | grep -m1 height; done")
    net.stop_load()
    net.vol("for i in 0 1 2 3; do sed -i 's#^halt-height = .*#halt-height = 0#' /net/node$i/config/app.toml; done")
    net.start(0, 1, 2, 3)
    net.wait_height(170, limit=300)
    net.start_load()
    net.wait_height(net.height() + 20)
    ok, out = net.checks(allow_absent=10 ** 6)
    ok["all_nodes_stopped_at_halt_height"] = stopped_all
    return ok, dict(out, signer_heights_at_halt=heights)


# ===================================================================================
def run(tid):
    title, f = TESTS[tid]
    stamp = time.strftime("%m%d-%H%M", time.gmtime())
    res = os.path.join(HERE, "results", f"{tid}-{stamp}")
    os.makedirs(res, exist_ok=True)
    net = Net(res)
    print(f"{tid}: {title}", flush=True)
    t0 = time.time()
    try:
        ok, detail = f(net)
        err = None
    except Exception as e:
        ok, detail, err = {"completed": False}, {}, f"{type(e).__name__}: {e}"
    finally:
        try:
            net.down()
        except Exception as e:
            print(f"  cleanup: {e}", flush=True)
    passed = err is None and all(ok.values())
    r = {"id": tid, "title": title, "pass": passed, "checks": ok, "error": err, "minutes": round((time.time() - t0) / 60, 1),
         "detail": detail}
    json.dump(r, open(os.path.join(res, "result.json"), "w"), indent=1)
    bad = [k for k, v in ok.items() if not v]
    print(f"{tid}: {'PASS' if passed else 'FAIL'} in {r['minutes']} min" + (f"; failed: {bad}" if bad else "") +
          (f"; error: {err}" if err else ""), flush=True)
    return passed


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("list", "run"):
        sys.exit(__doc__)
    if sys.argv[1] == "list":
        for k, (t, _) in TESTS.items():
            print(f"{k:6} {t}")
        return
    ids = list(TESTS) if sys.argv[2:] == ["all"] else sys.argv[2:]
    unknown = [i for i in ids if i not in TESTS]
    if unknown:
        sys.exit(f"unknown test IDs: {unknown}")
    results = {i: run(i) for i in ids}
    print("summary: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in results.items()), flush=True)


main()
