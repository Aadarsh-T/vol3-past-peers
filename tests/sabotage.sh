#!/bin/bash
# Breaks the plugin in one place at a time: check.py must fail every time.
# sabotage.sh OUT_DIR ISF_DIR   (OUT_DIR-stress must exist too)
here=$(cd "$(dirname "$0")/.." && pwd); work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
run() { # name, text, replacement, [stress]
  d=$work/$1; mkdir -p "$d/plugins/linux" "$d/tests"; cp "$here/tests/check.py" "$d/tests/"
  python3 - "$here/plugins/linux/past_peers.py" "$d/plugins/linux/past_peers.py" "$2" "$3" <<'PY' || { echo "BAD PATCH $1"; return; }
import sys
s = open(sys.argv[1]).read()
if s.count(sys.argv[3]) != 1: sys.exit(f"found {s.count(sys.argv[3])} times: {sys.argv[3]}")
open(sys.argv[2], "w").write(s.replace(sys.argv[3], sys.argv[4]))
PY
  if python3 "$d/tests/check.py" ${4:-demo} "$OUT${4:+-stress}" "$ISF" > "$d/log" 2>&1; then echo "MISSED  $1"; else echo "caught  $1: $(grep -m1 -E '^FAIL|Error|issue' "$d/log" | cut -c1-90)"; fi
}
OUT=${1%/} ISF=$2
run clock-rate 'key=lambda hz: abs(hz' 'key=lambda hz: -abs(hz' &
run ports-swapped 'return family, proto, source, ports[0], target, ports[1]' 'return family, proto, source, ports[1], target, ports[0]' &
run udp-timeout 'return long if' 'return short if' &
wait
run tcp-stalled 'return chosen' 'return normal' &
run no-dead-namespaces 'self.dead_namespaces = self._find_dead_namespaces()' 'pass' &
run ignores-chains 'node = int(entry.hnnode.next)' 'node = 1' stress &
run live-shown-as-deleted 'or hit - offset in live' '' &
wait
