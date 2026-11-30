#!/usr/bin/env bash
# Real-path DoS check through OpenZiti (no config change, SONiC untouched):
# attacker = overlay identity `onap` (SDN-C sidecar) holding K idle TCP connections to sonic.internal:6513 for 20 s;
# probes  = openssl s_client handshake to the same service once per second (baseline 10 s, attack 20 s, recovery 30 s),
#           success = the PEP's server certificate (CN=netconf-adapter) is received within 10 s.
# Cross-checked on the PEP host $PEP_HOST (ss on :6513, zepdn-sf journal). Writes only to $OUT.   Usage: PEP_HOST=<PEP host> dos_overlay_check.sh <outdir> [K]
set -uo pipefail
OUT=${1:?outdir}; K=${2:-1}; mkdir -p "$OUT"
PEP_HOST=${PEP_HOST:?set PEP_HOST to the PEP host address}
SSH_PEP() { SSHPASS="$PASS_SERVER" timeout 30 sshpass -e ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no dis@$PEP_HOST "$@"; }
SS='ss -tn state established "( sport = :6513 )" | tail -n +2'

echo "== K=$K idle connections; pre $(date -u +%FT%TZ)" | tee "$OUT/check.log"
SSH_PEP "$SS" | tee "$OUT/ss-pre.txt" | tee -a "$OUT/check.log"
T_START=$(date -u +"%Y-%m-%d %H:%M:%S")

sudo microk8s kubectl -n onap exec -i onap-sdnc-0 -c sdnc -- bash -s -- "$K" > "$OUT/pod.txt" 2>&1 <<'EOF' &
K=$1
probe() {
  t0=$(date +%s.%N)
  if timeout 10 openssl s_client -connect sonic.internal:6513 </dev/null 2>/dev/null | grep -qE "CN ?= ?netconf-adapter"; then ok=1; else ok=0; fi
  echo "PROBE $1 $t0 $(date +%s.%N) $ok"
}
( sleep 10; echo "ATTACK_OPEN $(date +%s.%N)"
  for j in $(seq 1 "$K"); do ( exec 3<>/dev/tcp/sonic.internal/6513; sleep 20 ) & done; wait
  echo "ATTACK_CLOSE $(date +%s.%N)" ) &
for i in $(seq 0 59); do probe "$i" & sleep 1; done
wait
echo DONE
EOF
EXEC=$!
sleep 18                                                     # inside the attack window
echo "== during attack $(date -u +%FT%TZ)" | tee -a "$OUT/check.log"
SSH_PEP "$SS" | tee "$OUT/ss-attack.txt" | tee -a "$OUT/check.log"
wait $EXEC
sleep 3
echo "== post $(date -u +%FT%TZ)" | tee -a "$OUT/check.log"
SSH_PEP "$SS" | tee "$OUT/ss-post.txt" | tee -a "$OUT/check.log"
SSH_PEP "journalctl -u zepdn-sf --since '$T_START' --no-pager -o short-iso | grep -E 'TCP connection accepted|TLS handshake|Connection closed|Connection error|Connection limit|SERVER\\] Error'" > "$OUT/journal.txt" 2>&1
echo "journal lines: $(wc -l < "$OUT/journal.txt")" | tee -a "$OUT/check.log"
python3 - "$OUT/pod.txt" <<'PY' | tee "$OUT/summary.txt" | tee -a "$OUT/check.log"
import sys
L = open(sys.argv[1]).read().split("\n")
ao = float(next(l for l in L if l.startswith("ATTACK_OPEN")).split()[1])
ac = float(next(l for l in L if l.startswith("ATTACK_CLOSE")).split()[1])
P = [(int(i), float(a), float(b), int(o)) for _, i, a, b, o in (l.split() for l in L if l.startswith("PROBE"))]
t0 = min(p[1] for p in P)
print(f"attack: +{ao - t0:.1f}s .. +{ac - t0:.1f}s")
for ph, (a, b) in {"baseline": (t0, ao), "attack": (ao, ac), "recovery": (ac, t0 + 1e9)}.items():
    s = [p for p in P if a <= p[1] < b]; ok = sorted((p[2] - p[1]) * 1000 for p in s if p[3])
    print(f"{ph:9s} probes {len(s):2d} ok {len(ok):2d}  median {ok[len(ok)//2] if ok else float('nan'):6.0f} ms  max {ok[-1] if ok else float('nan'):6.0f} ms")
done = sorted(p[2] for p in P if p[3])
pts = [ao] + [d for d in done if ao <= d <= ac] + [ac]
print(f"longest gap without a completed handshake during the attack: {max(y - x for x, y in zip(pts, pts[1:])):.1f} s")
PY
