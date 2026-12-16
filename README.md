# W0 — post-quantum benchmark suite for the validator machine

One command measures every post-quantum signing and key-exchange operation the
production plan depends on, on the validator hardware itself (Xeon Gold 6154,
2 × 18 cores, no SHA-256 CPU instructions). The numbers decide the LMS settings,
the vote-extension cost per block, the TLS change and the gas price of ML-DSA
transactions. Nothing here changes the machine.

## How to run

```
git clone https://github.com/abhijitkrm/valbench.git && cd valbench
tmux new -s w0              # or screen: the run takes about 45-60 minutes
bash w0.sh validator-1      # any label; it is only written into the results
```

At the end it prints the path of one file, `out/w0-validator-1-<time>.tar.gz`.
Send it back through this repository:

```
bash push-results.sh        # copies the newest out/w0-*.tar.gz into results/, commits, pushes
```

(or by hand: `cp out/w0-*.tar.gz results/ && git add results && git commit -m "W0 results" && git push`).
Pushing needs write access to this repository from the machine (a token or a deploy key).

### Run 3 (16 Dec): the released LMS library

Runs 1 and 2 are done. Run 3 measures only the released library
[abhijitkrm/leanlms](https://github.com/abhijitkrm/leanlms) v0.2.0 with the chosen
parameters (two-level HSS, height 20 + 20, SHA-256, W4), about 10-15 minutes:

```
git pull
SKIP_SIG=1 PARTS=lib bash w0.sh validator-1
bash push-results.sh
```

Run it from a folder on the disk the validator's data lives on (or set
`STATE_DIR=/path/on/that/disk`): the part times the signer's state-file writes, which
wait for the disk. Details under **lib** below.

Options: `DRY=1` prints the plan and runs nothing; `SKIP_SIG=1` skips step 1;
`PARTS=lms,votes` runs only those parts; `FULL=1` adds the one-hour W8 height-20
tree build; `FORCE=1` runs on a busy machine (not recommended).

## Safety

- Reads and writes only inside this folder. No downloads, no installs, no root.
- No network: the TLS test talks to itself on 127.0.0.1.
- Everything runs at the lowest CPU priority (nice 19); it refuses to start if the
  load is above 70 % of the CPUs. Do not run it while this machine is signing for a
  live network: even at low priority it shares caches and memory bandwidth.
- Memory stays under 1 GB. Disk: a few MB of results. The lib part writes one small
  state file about 600 times with fsync, then deletes it.
- The machine description records CPU model and flags, core and memory counts and the
  kernel version. No host name, IP address or user name is recorded.

## What runs, why, and what to expect

Expectations come from the 10 Dec validator run (ML-DSA, SLH-DSA, ed25519) and the
14 Dec Ryzen 7950X run. SHA-256-based schemes ran about 4.5 times slower on this Xeon
than on the 7950X (SLH-DSA-128s verify 899 µs against 200 µs), because the Xeon has no
SHA-256 instructions; the LMS expectations below assume the same ratio.

### Step 1 — sigbench (about 20-25 minutes)

Signing and verifying on 1 core, then on 2, 4, 8, 16 and 17 cores of one socket,
with and without hyperthreads, split across both sockets, and the whole machine.
Re-runs the 10 Dec measurement and adds the LMS rows, so everything comes from one
session.

| Measures | Why | Expect (one core) |
|---|---|---|
| ed25519 sign / verify | today's validator votes, the baseline | about 15 / 40 µs |
| secp256k1 recover | today's account transactions, the gas baseline | not yet measured here (7950X: 99 µs, pure-Go build) |
| ML-DSA-65 sign / verify | future consensus key and account key | about 190 / 25 µs |
| SLH-DSA-128s, 128f | operator recovery key, release signing | 128s: about 0.9 s / 0.9 ms |
| LMS height 10, W4 and W8 | the second vote signature | W4 about 350 / 320 µs; W8 about 2.4 / 2.6 ms |
| Scaling to all cores | how verification spreads over 36 cores and 2 sockets | close to linear per physical core; hyperthreads add about 20-30 % |

### Step 2 — pqbench

**kem (about 1 minute).** ML-KEM-768 key generation, encapsulation and decapsulation,
against X25519. ML-KEM is the post-quantum half of the hybrid key exchange.
Expect each ML-KEM operation in the tens of microseconds, the same order as X25519,
with 1,184-byte keys and 1,088-byte ciphertexts.

**tls (about 1 minute).** Full TLS 1.3 handshakes, client and server both in the
process, one at a time: classic X25519 against hybrid X25519MLKEM768. This decides
whether the public endpoints switch to hybrid key exchange now (W7). Expect the hybrid
handshake to cost about 0.2-0.5 ms more CPU and about 1.2 KB more each way; the laptop
dry run showed 0.53 against 0.72 ms and 327 against 1,511 bytes sent by the client.
Connections are long-lived, so this should be negligible: the expected outcome is
"turn it on".

**lms (about 15-20 minutes).** For W4 and W8 at tree heights 10, 15 and 20: the time to
build the key (one thread, as the library does it), the memory the tree takes, sign
and verify time, signature and public-key sizes. Height 20 W8 is projected from the
per-key cost unless `FULL=1`.

| Setting | Expect: build (one thread) | Expect: sign / verify | Signature |
|---|---|---|---|
| H10 W4 | about 1 s | about 350 / 320 µs | 2,508 B |
| H15 W4 | about 25 s | the same | 2,668 B |
| H20 W4 | about 12-15 minutes | the same | 2,828 B |
| H10 W8 | about 6 s | about 2.4 / 2.6 ms | 1,452 B |
| H15 W8 | about 3-4 minutes | the same | 1,612 B |
| H20 W8 | about 1.5-2 hours (projected) | the same | 1,772 B |

Sign and verify cost barely depend on the height; build time doubles with each extra
level. A single tree of height 20 holds about a million signatures: at two blocks a
second that is about 6 days of precommits, so a single tree is not enough on its own.
That leads to the next part.

**hss (about 1 minute).** Two LMS trees stacked: the upper tree signs the lower tree's
public key, the lower tree signs votes. A 20 + 20 stack holds about a trillion
signatures (effectively unlimited); only the small lower tree has to be rebuilt when it
runs out. Measures verify with the upper signature already checked (it changes only
when the lower tree changes) and without. Expect cached verify to equal one LMS verify
(about 320 µs for W4) and uncached to be twice that; signature 5,716 B (W4) or 3,604 B
(W8) for 20 + 20.

**votes (about 4-5 minutes).** The real consensus job: checking one height's precommits
for 4, 8, 20, 50 and 100 validators, in eight modes:

| Mode | What it is |
|---|---|
| ed25519 | today |
| ed25519 + LMS | CometBFT now, with LMS in the vote extension (decision D-7) |
| ML-DSA-65 | the consensus key alone, after CometBFT v0.40 |
| ML-DSA-65 + LMS | the final design |
| FN-DSA-512 | comparison: Falcon as the consensus key instead of ML-DSA-65 |
| FN-DSA-512 + LMS | comparison: the final design with Falcon |
| ML-DSA-65 + own LMS | the final design with our own LMS implementation (below) |
| ML-DSA-65 + own LMS SHA-256/192 | the same with 24-byte hashes |

Each reports CPU per height on one thread, wall time per height with all threads
sharing the votes, and signature bytes per height. CometBFT checks votes as they
arrive rather than all at once, so CPU per height is the cost and wall time is the
best case. Expectations at 20 validators:

| Mode | CPU per height | Wall per height | Bytes per height |
|---|---|---|---|
| ed25519 | about 0.8 ms | about 0.1 ms | 1.3 KB |
| ed25519 + LMS (W4) | about 7 ms | about 0.4-0.6 ms | 51 KB |
| ML-DSA-65 + LMS (W4) | about 7 ms | about 0.4-0.6 ms | 116 KB |

At 100 validators, five times the CPU and bytes. LMS verification dominates; that is
the number that decides W4 against W8.

**lib (run 3, about 10-15 minutes).** The released library
`github.com/abhijitkrm/leanlms` v0.2.0 (the lmsown code above, plus HSS signing, the
`Signer` and its durable `FileStore`), with the D-8 parameters: HSS 20 + 20, SHA-256, W4.
First w0.sh runs the library's own test suite, `bin/leanlms.test.linux-amd64`, from
`leanlms-tests/` (RFC 8554, all RFC 9858 vectors including the height-20 rebuild, NIST
ACVP, interoperability with trailofbits/lms-go, signer and state-file tests); the log
says "leanlms v0.2.0 tests passed". Then it reports:

- key generation (top tree), first start (first bottom tree), memory, sizes;
- signing through the `Signer` with a `FileStore`: p50, p99, p99.9 and slowest
  signature, separately for the 1 in 64 signatures that write the state, and the
  state write alone (write, fsync, rename, folder fsync);
- a cold restart: parse the private key, open the state, first signature possible;
- HSS verify on one thread (both levels, and the bottom level alone, as a verifier
  that caches the upper level would) and verifies per second on 1..all threads;
- verify latency on one goroutine while a height-20 tree is built on all, half and a
  quarter of the threads and on 4 (the background build of the next bottom tree);
- one height's precommits for 4..100 validators with ML-DSA-65 + HSS, upper level
  checked and cached, and against a one-level key; CPU, wall and bytes.

Expected from the laptop and run 2: keygen and first start about 3 s each on all
threads; HSS verify about 105 µs (two levels), bottom level alone about 53 µs;
8 validators ML-DSA-65 + HSS about 1.1 ms CPU uncached, 0.68 ms cached, 67 KB.
The state write is the unknown: on the laptop it takes about 10 ms.

**lmsown (about 2-3 minutes).** Our own RFC 8554 LMS implementation (`src/pqbench/lmsown`),
written because the first W0 run showed lms-go stops scaling past about 17 cores.
It does not allocate on the verify path, and it hashes eight independent Winternitz
chains at once with AVX2 (each chain step is exactly one SHA-256 block; this Xeon has
no SHA-256 instructions). It also covers SHA-256/192 (24-byte hashes, NIST SP 800-208,
RFC 9858), which makes signatures about 40 % smaller.

Before timing it, w0.sh runs `bin/lmsown.test.linux-amd64`: the AVX2 code against
Go's SHA-256 on random blocks, the RFC 8554 and SHA-256/192 known-answer vectors, and
signatures exchanged both ways with lms-go for every hash size and Winternitz value.
The log says "lmsown correctness tests passed"; if it says FAILED, the lmsown
timings are not valid. The part's first line names the hashing path: it should say
`avx2 x8` here.

It reports, for SHA-256 and SHA-256/192 at W4 and W8 (tree height 10): key
generation, sign and verify for our code and verify for lms-go side by side;
verifies per second on 1, 2, 4, 8, 16, 36 and 72 threads for lms-go and ours; and
height-20 key generation on all threads. Sizes: W4 signature 2,508 B (SHA-256) and
1,500 B (SHA-256/192); a two-level 20 + 20 key 5,716 B and 3,532 B.

Expectations (estimates; the laptop has no AVX2, where ours is already twice as fast
as lms-go on one core and scales with cores while lms-go does not):

| | lms-go (first run) | ours, expected |
|---|---|---|
| W4 SHA-256 verify, one core | 188 µs pinned, 314 µs unpinned | about 50-90 µs |
| W4 SHA-256/192 verify | — | about 25 % less than SHA-256 |
| verifies per second, all cores | about 10× one core | close to 30× one core or more |
| height-20 W4 tree, all cores | 2.3 minutes (8 threads, no gain beyond) | well under a minute |

**fndsa (under 1 minute).** FN-DSA (Falcon, NIST draft FIPS 206) with
`github.com/pornin/go-fn-dsa` v0.3.0, at 512 (level 1) and 1024 (level 5): key
generation, sign and verify on one thread, verifications per second on all threads,
and sizes. It is here as the small-signature alternative to ML-DSA-65: a 666-byte
signature against 3,309. Sizes are fixed: public key 897 / 1,793 B, signature 666 /
1,280 B. Not yet measured on this machine; laptop (Apple arm64) figures for scale:

| Operation | FN-DSA-512 | FN-DSA-1024 |
|---|---|---|
| key generation | about 5.6 ms | about 22 ms |
| sign | about 0.34 ms | about 0.85 ms |
| verify | about 27 µs | about 58 µs |

Expect the Xeon somewhat slower (no wide-vector code in this library); verify should
stay close to ML-DSA-65's 24.8 µs here, signing several times slower than ML-DSA-65's
192 µs. Signing uses floating point, which is why FN-DSA is harder to put in hardware
signers and why it is a comparison, not the plan.

**keygen (about 1 minute).** LMS one-time keys built per second on 1, 2, 4, 8, 16 and
all threads, and the projected time to build a height-20 tree that way. A signer can
build its next tree in the background in parallel, which the library does not do on
its own. Expect about 1,300 keys per second per core for W4 (a height-20 tree in about
30-60 seconds on all cores) and about 170 per core for W8.

## What the results decide

1. **W4 or W8.** W4 unless the bytes per height are a problem: W8 cuts the LMS
   signature by about 42 % but makes verification about 8 times slower.
2. **Tree shape.** Expected: a two-level stack (HSS), the lower tree small enough to
   rebuild in under a minute in the background and large enough to last at least a
   day; the upper tree large enough that the whole key lasts years.
3. **The vote-extension budget.** Verification per height at the expected validator
   count must stay a small share of the block time. If it is not, the parallel
   verification in the vote-extension handler becomes a requirement.
4. **Hybrid TLS.** On, unless the handshake cost is unexpectedly large.
5. **Gas for ML-DSA transactions.** From ML-DSA-65 verify against secp256k1 recover
   on one core.
6. **Our own LMS and SHA-256/192.** Whether our implementation is fast and scalable
   enough to replace lms-go (decision D-2), and whether SHA-256/192's 40 % smaller
   signatures are worth its smaller hash (decision D-8).
7. **FN-DSA or ML-DSA.** Whether FN-DSA-512's smaller signature (and bytes per height)
   is worth its slower signing and floating-point signer.

## Files in the result

| File | Content |
|---|---|
| `machine.txt` | CPU, cores, memory, kernel, checksums of the two binaries |
| `sig-<label>-*.tsv` | step 1 rows: layout, operation, threads, signatures per second, µs per signature |
| `sigbench.out` | step 1 console output and summary tables |
| `pqbench-<part>.tsv` | step 2 rows: part, name, value, unit, note |
| `pqbench-<part>.err` | empty unless a part failed |
| `progress.log` | start and end time of each step |

A part that fails leaves its message in its `.err` file and the run continues.
