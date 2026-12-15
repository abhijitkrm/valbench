#!/usr/bin/env bash
# sigbench.sh — signing against verifying, on one core and on many, single and batched.
#
# Runs ./bin/sigbench (see sigbench/main.go for the operations) pinned to:
#
#   1-core           one idle core
#   N-same           N cores of one socket, N = 2, 4, 8, 16, all idle cores
#   N-threads        those cores with both hyperthreads
#   N-split          N cores, half per socket
#   N-both           every idle core of both sockets
#   N-both-threads   the same with both hyperthreads (the whole machine)
#
# Three tables: signatures per second in total, microseconds per signature on
# one thread, and the layout's speed-up over 1-core.
#
# Separation from anything else on the machine, as numabench.sh:
#   - docker mode starts ONE container at a time, "sigbench-<pid>", from its own
#     image "sigbench:local" (made from ./bin/sigbench, nothing pulled) and
#     removes both at the end; its only other docker call is `docker ps`.
#   - the container: no network, read-only, no volumes, no capabilities, 1 GB
#     memory cap, lowest CPU weight, only the listed CPUs.
#   - only cores idle now are used, never CPU 0's core; it refuses to start on a
#     busy machine. Anything else on the machine wins the CPU when it wants it.
#   - plain mode (no docker): taskset, nice 19.
#
# Usage:   bash sigbench.sh <label>
# Options: MAXN=17     most cores used per socket
#          SECS=2      seconds per operation
#          ONLY=verify run only operations whose name contains this
#          MODE=plain  no docker
#          DRY=1       print the layouts and CPUs, run nothing
#          FORCE=1     run even when the machine is busy
# Time:    about 85 s per layout at SECS=2 (35 operations: classical, post-quantum and
#          the stateful hash-based LMS rows, which also set up two keys per layout).
#          ONLY=mldsa, ONLY=slhdsa, ONLY=lms or ONLY=ed25519 runs one family.
set -euo pipefail

LABEL=${1:?usage: bash sigbench.sh <label>}
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$HERE/bin
OUT=$HERE/out
MAXN=${MAXN:-17}
SECS=${SECS:-2}
ONLY=${ONLY:-}
DRY=${DRY:-0}
FORCE=${FORCE:-0}
OS=$(uname -s)
ARCH=$(uname -m)
case "$OS-$ARCH" in
  Linux-x86_64) SUF=linux-amd64 ;;
  Darwin-arm64) SUF=darwin-arm64 ;;
  *) echo "sigbench: no binary for $OS-$ARCH" >&2; exit 1 ;;
esac
[ -x "$BIN/sigbench.$SUF" ] || { echo "sigbench: missing $BIN/sigbench.$SUF" >&2; exit 1; }
MODE=${MODE:-plain}   # binaries run directly; MODE=docker for containers
if [ -z "$MODE" ]; then
  if [ "$OS" = Linux ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then MODE=docker; else MODE=plain; fi
fi

# ---- topology: idle physical cores per memory node --------------------------
# CORES_<node> = space-separated cores, each "cpu,sibling"; idlest first.
NODES=0
CORES_0=""
CORES_1=""
if [ "$OS" = Linux ]; then
  ncpu=$(nproc)
  load=$(cut -d' ' -f1 /proc/loadavg)
  if awk -v l="$load" -v n="$ncpu" 'BEGIN{exit !(l > 0.7*n)}'; then
    echo "sigbench: load $load on $ncpu CPUs — the machine is busy." >&2
    [ "$FORCE" = 1 ] || { echo "sigbench: not starting (FORCE=1 to override)." >&2; exit 2; }
  fi
  snap() { awk '/^cpu[0-9]/{t=0; for(i=2;i<=9;i++) t+=$i; print substr($1,4), t, $5+$6}' /proc/stat; }
  s1=$(snap); sleep 3; s2=$(snap)
  idle=$(paste <(echo "$s1") <(echo "$s2") | awk '{dt=$5-$2; di=$6-$3; printf "%d %.1f\n", $1, (dt>0? 100*di/dt : 0)}')
  nodes=$(ls -d /sys/devices/system/node/node[0-9]* 2>/dev/null | sed 's/.*node//' | sort -n | head -2)
  [ -n "$nodes" ] || nodes=0
  for nd in $nodes; do
    list=""
    for d in /sys/devices/system/cpu/cpu[0-9]*; do
      c=${d##*cpu}
      if [ -d /sys/devices/system/node/node0 ]; then [ -e "$d/node$nd" ] || continue; fi
      sib=$(cat "$d/topology/thread_siblings_list" 2>/dev/null || echo "$c")
      sib=$(echo "$sib" | tr '-' ',')
      first=${sib%%,*}
      [ "$first" = "$c" ] || continue
      [ "$first" = 0 ] && continue
      lo=100
      for s in $(echo "$sib" | tr ',' ' '); do
        v=$(echo "$idle" | awk -v s="$s" '$1==s{print $2}')
        lo=$(awk -v a="$lo" -v b="${v:-0}" 'BEGIN{print (b<a)?b:a}')
      done
      # Only cores that are at least 90% idle right now.
      awk -v v="$lo" 'BEGIN{exit !(v >= 90)}' && list="$list$lo $sib"$'\n'
    done
    sorted=$(printf '%s' "$list" | sort -rn | awk '{print $2}' | head -"$MAXN" | tr '\n' ' ')
    eval "CORES_$NODES=\"\$sorted\""
    eval "NODEID_$NODES=$nd"
    NODES=$((NODES + 1))
  done
else
  NODES=1
  CORES_0=$(seq 1 "$MAXN" | tr '\n' ' ') # macOS: no pinning, the numbers are placeholders
  NODEID_0=0
fi
NODEID_0=${NODEID_0:-0}; NODEID_1=${NODEID_1:-1}
n0=$(echo $CORES_0 | wc -w | tr -d ' '); n1=$(echo $CORES_1 | wc -w | tr -d ' ')
[ "$n0" -ge 1 ] || { echo "sigbench: no idle core found on memory node $NODEID_0." >&2; exit 2; }
take() { echo $1 | tr ' ' '\n' | head -"$2" | tr '\n' ' '; } # take "<cores>" <n>

# ---- layouts: name | CPUs (comma list) ---------------------------------------
cpus() { echo $1 | tr ' ' '\n' | cut -d, -f1 | paste -sd, -; }   # first thread of each core
both() { echo $1 | tr ' ' ',' ; }                                # every thread of each core
cnt() { echo "$1" | tr ',' '\n' | grep -c . ; }
LAYOUTS="1-core|$(cpus "$(take "$CORES_0" 1)")"
lim=$n0; [ "$lim" -gt "$MAXN" ] && lim=$MAXN
sizes=""; for n in 2 4 8 16; do [ "$n" -le "$lim" ] && sizes="$sizes $n"; done
case " $sizes " in *" $lim "*) ;; *) [ "$lim" -ge 2 ] && sizes="$sizes $lim" ;; esac
top=0
for n in $sizes; do
  top=$n
  LAYOUTS="$LAYOUTS
$n-same|$(cpus "$(take "$CORES_0" $n)")"
done
if [ "$top" -ge 2 ] && [ "$OS" = Linux ]; then
  ht=$(both "$(take "$CORES_0" $top | sed 's/ *$//')")
  [ "$(cnt "$ht")" -gt "$top" ] && LAYOUTS="$LAYOUTS
$(cnt "$ht")-threads|$ht"
fi
if [ "$NODES" -ge 2 ] && [ "$top" -ge 2 ]; then
  h=$((top / 2))
  [ "$n1" -ge "$h" ] && LAYOUTS="$LAYOUTS
$((h * 2))-split|$(cpus "$(take "$CORES_0" $h)$(take "$CORES_1" $h)")"
  t1=$top; [ "$n1" -lt "$t1" ] && t1=$n1
  if [ "$t1" -ge 1 ]; then
    all="$(take "$CORES_0" $top)$(take "$CORES_1" $t1)"
    LAYOUTS="$LAYOUTS
$((top + t1))-both|$(cpus "$all")"
    bt=$(both "$(echo $all | sed 's/ *$//')")
    [ "$(cnt "$bt")" -gt $((top + t1)) ] && LAYOUTS="$LAYOUTS
$(cnt "$bt")-both-threads|$bt"
  fi
fi

NAME=sigbench-$$
IMG=sigbench:local
echo "sigbench: label=$LABEL mode=$MODE memory_nodes=$NODES secs=$SECS"
echo "sigbench: idle cores  node $NODEID_0: ${CORES_0:-none}  node $NODEID_1: ${CORES_1:-none}"
echo "sigbench: layouts (name | CPUs):"
echo "$LAYOUTS" | sed 's/^/  /'
if [ "$MODE" = docker ]; then
  echo "sigbench: other containers on this machine (read-only listing, none is touched):"
  docker ps --format '  {{.Names}}  {{.Status}}' || true
fi
[ "$DRY" = 1 ] && { echo "sigbench: DRY=1 — nothing was run."; exit 0; }

cleanup() {
  if [ "$MODE" = docker ]; then
    docker ps -aq --filter "name=^${NAME}$" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker rmi "$IMG" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM
if [ "$MODE" = docker ]; then
  tar -c -C "$BIN" "sigbench.$SUF" | docker import - "$IMG" >/dev/null
fi

mkdir -p "$OUT"
RES=$OUT/sig-$LABEL-$(date +%Y%m%d-%H%M%S).tsv
{
  echo "# label	$LABEL"
  if [ "$OS" = Linux ]; then
    echo "# cpu	$(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo)"
    echo "# flags	$(grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -E '^(avx2|avx512f|avx512ifma|sha_ni|adx|bmi2)$' | tr '\n' ' ')"
  else
    echo "# cpu	$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo ?)"
  fi
  echo "# mode	$MODE"
  echo "# columns	layout	op	threads	sigs_per_s	us_per_sig_per_thread"
} > "$RES"

nlay=$(echo "$LAYOUTS" | grep -c .)
per=$(( 85 * SECS / 2 ))
echo "sigbench: $nlay layouts, about $per s each, about $(( nlay * per / 60 )) min in total; each result prints as it finishes"
li=0
echo "$LAYOUTS" | while IFS='|' read -r lname list; do
  [ -n "$lname" ] || continue
  li=$((li + 1))
  n=$(cnt "$list")
  echo
  echo "sigbench: [$(date -u +%H:%M:%S) UTC] layout $li/$nlay: $lname ($n threads on CPUs $list), about $(( (nlay - li + 1) * per / 60 )) min left"
  printf '  %-28s %14s %18s\n' operation "sigs/s total" "us/sig per thread"
  args="-threads $n -secs $SECS -label $lname"
  [ -n "$ONLY" ] && args="$args -only $ONLY"
  case "$MODE" in
    docker)
      docker run --rm --name "$NAME" --network none --read-only \
        --cpuset-cpus "$list" --cpu-shares 2 --memory 1g --memory-swap 1g --pids-limit 512 \
        --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
        "$IMG" "/sigbench.$SUF" $args ;;
    plain)
      if [ "$OS" = Linux ]; then taskset -c "$list" nice -n 19 "$BIN/sigbench.$SUF" $args
      else nice -n 19 "$BIN/sigbench.$SUF" $args; fi ;;
  esac | while IFS= read -r line; do
    case "$line" in
      '#'*) echo "  $line" ;;
      *) echo "$line" >> "$RES"
         IFS=$'\t' read -r _ op _ ps us <<< "$line"
         printf '  %-28s %14s %18s\n' "$op" "$ps" "$us" ;;
    esac
  done || true
done

tab() { # tab <title> <awk expression of value> <format>
  echo; echo "sigbench: $1"
  awk -F'\t' -v F="$3" '!/^#/{v[$2,$1]='"$2"'; if(!($1 in ls)){ls[$1]=1; lo[++nl]=$1}; if(!($2 in ms)){ms[$2]=1; mo[++nm]=$2}}
    END{printf "%-28s", "operation"; for(i=1;i<=nl;i++) printf "%16s", lo[i]; print "";
        for(j=1;j<=nm;j++){printf "%-28s", mo[j]; for(i=1;i<=nl;i++){x=v[mo[j],lo[i]]; if(x!="") printf F, x; else printf "%16s", "-"} print ""}}' "$RES"
}
tab "thousand signatures per second, all threads together" '$4/1000' '%16.1f'
tab "microseconds per signature on one thread (lower is better)" '$5' '%16.2f'
echo; echo "sigbench: speed-up over 1-core (the thread count is the ideal)"
awk -F'\t' '!/^#/{v[$2,$1]=$4; if(!($1 in ls)){ls[$1]=1; lo[++nl]=$1}; if(!($2 in ms)){ms[$2]=1; mo[++nm]=$2}}
  END{printf "%-28s", "operation"; for(i=1;i<=nl;i++) printf "%16s", lo[i]; print "";
      for(j=1;j<=nm;j++){printf "%-28s", mo[j]; for(i=1;i<=nl;i++){b=v[mo[j],"1-core"]; x=v[mo[j],lo[i]]; if(b>0 && x>0) printf "%16.1f", x/b; else printf "%16s", "-"} print ""}}' "$RES"
echo; echo "sigbench: key and signature sizes in bytes (last column: signature bytes per order when one signature covers 64 orders)"
"$BIN/sigbench.$SUF" -sizes | tee -a "$RES.sizes"
echo; echo "sigbench: results in $RES"
