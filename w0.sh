#!/usr/bin/env bash
# w0.sh — post-quantum benchmark suite (W0) for the validator machine.
#
# Runs, in order, and saves everything under out/w0-<label>-<UTC time>/:
#   1. sigbench.sh  signing and verifying, 1 core to the whole machine:
#                   ed25519, secp256k1, ML-DSA-44/65/87, SLH-DSA, LMS (height 10)
#   2. pqbench      kem      ML-KEM-768 and X25519
#                   tls      TLS 1.3 handshakes, X25519 against X25519MLKEM768 (127.0.0.1 only)
#                   lms      LMS at heights 10, 15, 20: key generation, sign, verify, sizes
#                   hss      two-level LMS: verify cached and uncached, sizes
#                   votes    one height's precommits for 4..100 validators, 8 signature modes
#                   lmsown   our own RFC 8554 LMS (AVX2, SHA-256 and SHA-256/192) against lms-go
#                   fndsa    FN-DSA (Falcon) 512 and 1024: key generation, sign, verify, sizes
#                   keygen   LMS one-time keys per second on 1..all threads
#                   lib      run 3: the released library abhijitkrm/leanlms v0.2.0, HSS 20+20
#                            (keygen, restart, Signer + FileStore signing and state writes,
#                            verify during a tree build, votes with ML-DSA-65 + HSS)
#   3. a machine description (CPU model and flags, cores, memory, kernel) — no host
#      name, IP address or user name is recorded.
# At the end it packs the folder into out/w0-<label>-<time>.tar.gz: send that file back.
#
# Usage:    bash w0.sh <label>            e.g. bash w0.sh validator-1
#           Run 3 only:  SKIP_SIG=1 PARTS=lib bash w0.sh validator-1   (about 10-15 minutes)
# Options:  SKIP_SIG=1   skip step 1 (sigbench, about 20-25 minutes)
#           PARTS=lms,votes  run only these pqbench parts
#           FULL=1       also build the height-20 W8 LMS tree (adds about an hour)
#           SECS=3       seconds per timed loop in pqbench
#           STATE_DIR=/path  where the lib part writes its state file (default: inside this
#                        folder). Put it on the disk the validator's data lives on.
#           FORCE=1      run even if the machine looks busy
#           DRY=1        print what would run, run nothing
# Safety:   reads and writes only inside this folder; no network except 127.0.0.1
#           (the TLS part); everything runs at nice 19, so other work on the
#           machine wins the CPU; refuses to start when load is above 70 % of CPUs.
# Expected: about 45-60 minutes in total (see README.md).
set -euo pipefail
LABEL=${1:?usage: bash w0.sh <label>}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || { echo "w0: needs Linux x86_64" >&2; exit 1; }
for b in bin/sigbench.linux-amd64 bin/pqbench.linux-amd64 bin/lmsown.test.linux-amd64 bin/leanlms.test.linux-amd64; do [ -x "$b" ] || chmod +x "$b"; done
TS=$(date -u +%Y%m%d-%H%M%S)
RUN=out/w0-$LABEL-$TS
SECS=${SECS:-3}
PARTS=${PARTS:-kem,tls,lms,hss,votes,lmsown,fndsa,keygen,lib}
ncpu=$(nproc); load=$(cut -d' ' -f1 /proc/loadavg)
echo "w0: label=$LABEL cpus=$ncpu load=$load parts=$PARTS secs=$SECS sigbench=$([ "${SKIP_SIG:-0}" = 1 ] && echo skip || echo run) full=${FULL:-0}"
if awk -v l="$load" -v n="$ncpu" 'BEGIN{exit !(l > 0.7*n)}'; then
  echo "w0: load $load on $ncpu CPUs — the machine is busy." >&2
  [ "${FORCE:-0}" = 1 ] || { echo "w0: not starting (FORCE=1 to override)." >&2; exit 2; }
fi
if [ "${DRY:-0}" = 1 ]; then
  echo "w0: DRY=1 — would write $RUN/ and $RUN.tar.gz"; DRY=1 bash sigbench.sh "$LABEL" || true; exit 0
fi
mkdir -p "$RUN"
log() { echo "[$(date -u +%H:%M:%S) UTC] $*" | tee -a "$RUN/progress.log"; }

log "machine description"
{
  echo "kernel $(uname -r)"
  lscpu 2>/dev/null | grep -vE '^(Vulnerability|Flags)' || true
  grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -xE 'sha_ni|avx2|avx512f|aes|bmi2|adx' | tr '\n' ' '; echo
  numactl -H 2>/dev/null | head -4 || true
  free -g | head -2
  echo "governor $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  sha256sum bin/*.linux-amd64
} > "$RUN/machine.txt" 2>&1

if [ "${SKIP_SIG:-0}" != 1 ]; then
  log "step 1/2: sigbench (about 20-25 min)"
  t0=$(date +%s)
  bash sigbench.sh "$LABEL" 2>&1 | tee "$RUN/sigbench.out" || log "sigbench exited $? (see sigbench.out)"
  log "step 1/2 done in $(( ($(date +%s) - t0) / 60 )) min"
  mv out/sig-"$LABEL"-*.tsv* "$RUN"/ 2>/dev/null || true
fi

log "step 2/2: pqbench parts $PARTS"
case ",$PARTS," in *,lmsown,*)
  # Prove the own LMS (AVX2 path forced on) against standard SHA-256, the RFC 8554 and
  # SHA-256/192 known answers and lms-go, on this CPU, before timing it.
  [ -x bin/lmsown.test.linux-amd64 ] || chmod +x bin/lmsown.test.linux-amd64
  if LMSOWN_FORCE_AVX2=1 nice -n 19 ./bin/lmsown.test.linux-amd64 -test.count=1 -test.v > "$RUN/lmsown-tests.out" 2>&1; then
    log "  lmsown correctness tests passed ($(grep -c '^--- PASS' "$RUN/lmsown-tests.out") tests; see lmsown-tests.out)"
  else
    log "  lmsown correctness tests FAILED (see lmsown-tests.out); its timings are not valid"
    tail -20 "$RUN/lmsown-tests.out"
  fi ;;
esac
case ",$PARTS," in *,lib,*)
  # The released library's own test suite (RFC 8554, RFC 9858, NIST ACVP, interop with
  # trailofbits/lms-go, signer and state tests) on this CPU, AVX2 path forced on.
  if (cd leanlms-tests && LEANLMS_FORCE_AVX2=1 nice -n 19 ../bin/leanlms.test.linux-amd64 -test.count=1 -test.v) > "$RUN/leanlms-tests.out" 2>&1; then
    log "  leanlms v0.2.0 tests passed ($(grep -c '^--- PASS' "$RUN/leanlms-tests.out") tests; see leanlms-tests.out)"
  else
    log "  leanlms v0.2.0 tests FAILED (see leanlms-tests.out); the lib timings are not valid"
    tail -20 "$RUN/leanlms-tests.out"
  fi ;;
esac
IFS=, read -ra P <<< "$PARTS"
for p in "${P[@]}"; do
  log "  pqbench $p"
  extra=""; [ "${FULL:-0}" = 1 ] && extra="-full"
  if [ "$p" = lib ]; then
    sdir=${STATE_DIR:-$HERE/$RUN/lib-state}/pqbench-lib-$TS; mkdir -p "$sdir"; extra="$extra -dir $sdir"
    df -hT "$sdir" 2>/dev/null | tail -1 | awk '{print "state disk: type " $2 ", size " $3}' >> "$RUN/machine.txt" || true
  fi
  t0=$(date +%s)
  nice -n 19 ./bin/pqbench.linux-amd64 -part "$p" -secs "$SECS" -label "$LABEL" $extra 2> "$RUN/pqbench-$p.err" \
    | tee "$RUN/pqbench-$p.tsv" | awk -F'\t' '/^#/{print "    " $0; fflush(); next} $1=="part"{next} {printf "    %-40s %14s %-8s %s\n", $2, $3, $4, $5; fflush()}' \
    || log "  pqbench $p exited $? (see pqbench-$p.err)"
  [ "$p" = lib ] && rm -rf "$sdir"
  log "  pqbench $p done in $(( $(date +%s) - t0 )) s"
done

tar -czf "$RUN.tar.gz" -C out "$(basename "$RUN")"
log "done: send back $HERE/$RUN.tar.gz ($(du -h "$RUN.tar.gz" | cut -f1))"
