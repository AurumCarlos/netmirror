#!/usr/bin/env bash
# Namespace test bench: builds each fake network of tests/topologies/, captures
# traffic at the observer point with netmirror, infers a model and scores it
# against the topology's truth.json.
#
#   tests/netns/run.sh BUILD_DIR all|TOPOLOGY...
#
# Environment: CAPTURE_S (capture length, default 45), KEEP=1 (keep workdir),
# OUT (results directory, default BUILD_DIR/netns).
#
# Fails if the observer interface transmitted anything during the capture,
# if a tool fails, or if a topology scores below its truth.json "min_f1".
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
BUILD=${1:?usage: run.sh BUILD_DIR all|TOPOLOGY...}
shift
[ $# -gt 0 ] || set -- all
case $BUILD in /*) ;; *) BUILD=$root/$BUILD ;; esac
NM=$BUILD/netmirror
TOOLS=$BUILD
OUT=${OUT:-$BUILD/netns}
export CAPTURE_S=${CAPTURE_S:-45}

if [ "$(id -u)" != 0 ]; then
	echo "check-netns needs root (network namespaces); try: sudo make check-netns" >&2
	exit 1
fi
for t in ip dnsmasq busybox tc iptables; do
	command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done
[ -x "$NM" ] || { echo "missing $NM; run make first" >&2; exit 1; }

topos=()
if [ "$1" = all ]; then
	for d in "$root"/tests/topologies/*/; do topos+=("$(basename "$d")"); done
else
	topos=("$@")
fi

mkdir -p "$OUT"
status=0
results=()
for t in "${topos[@]}"; do
	dir=$root/tests/topologies/$t
	[ -f "$dir/topo.sh" ] || { echo "no such topology: $t" >&2; status=1; continue; }
	export WORK=$OUT/$t
	rm -rf "$WORK"
	mkdir -p "$WORK"
	chmod 755 "$WORK"
	(
		set -u
		export TOOLS
		# shellcheck source=lib.sh
		. "$here/lib.sh"
		# shellcheck disable=SC1090
		. "$dir/topo.sh"
		trap teardown EXIT
		trap 'exit 130' INT TERM
		need=$(type -t topo_requires >/dev/null && topo_requires)
		for x in $need; do
			if ! command -v "$x" >/dev/null && [ ! -x "/usr/lib/frr/$x" ]; then
				log "$t: SKIP (missing $x)"
				exit 77
			fi
		done
		log "$t: building"
		topo_up || fail "topo_up"
		sleep "${SETTLE:-1}"
		tx0=$(obs_tx)
		log "$t: capturing ${CAPTURE_S}s on obs0"
		nsx obs "$NM" capture -q -i obs0 -d "$CAPTURE_S" -o "$WORK/capture.pcapng" \
			>"$LOGS/capture.log" 2>&1 &
		cap=$!
		sleep 1
		topo_traffic || fail "topo_traffic"
		wait "$cap" || fail "capture failed: $(cat "$LOGS/capture.log")"
		tx1=$(obs_tx)
		if [ "$tx0" != "$tx1" ]; then
			fail "observer transmitted $((tx1 - tx0)) packets during a passive capture"
		fi
		log "$t: observer TX counter unchanged ($tx1): passive"
		echo "$tx0 $tx1" >"$WORK/observer-tx"
	)
	rc=$?
	if [ $rc = 77 ]; then
		continue
	elif [ $rc != 0 ]; then
		status=1
		continue
	fi
	(
		cd "$WORK" || exit 1
		"$NM" infer capture.pcapng -o model.json 2>"$WORK/log/infer.log" || exit 1
		"$NM" show model.json >show.txt || exit 1
		"$NM" show --redact model.json >show-redacted.txt || exit 1
		"$TOOLS/nmscore" --json score.json "$dir/truth.json" model.json >score.txt || exit 1
	) || { echo "$t: inference or scoring failed" >&2; status=1; continue; }
	echo "== $t"
	cat "$WORK/score.txt"
	results+=("$WORK/score.json")
	min=$(sed -n 's/.*"min_f1": *\([0-9.]*\).*/\1/p' "$dir/truth.json")
	f1=$(sed -n 's/^TOTAL.*F1 \([0-9.]*\)$/\1/p' "$WORK/score.txt")
	if [ -n "$min" ] && [ -n "$f1" ] && awk "BEGIN{exit !($f1 < $min)}"; then
		echo "$t: F1 $f1 below the minimum $min" >&2
		status=1
	fi
	[ "${KEEP:-0}" = 1 ] || rm -f "$WORK/capture.pcapng"
done

if [ ${#results[@]} -gt 0 ]; then
	"$TOOLS/nmscore" --summary "${results[@]}" >"$OUT/RESULTS.md"
	echo
	cat "$OUT/RESULTS.md"
fi
exit $status
