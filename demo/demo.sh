#!/usr/bin/env bash
# netmirror demo: builds a fake home network in network namespaces (the
# 02-home-services bench topology), captures it passively from an
# observer, infers the model, shows it and exports a containerlab lab.
# Everything shown is redacted, and no real network is touched.
#
#   sudo demo/demo.sh [BUILD_DIR]        (default build/default; run make first)
#
# To record it:
#   asciinema rec --cols 120 --rows 42 -i 2 -c "sudo demo/demo.sh" demo/demo.cast
#   agg demo/demo.cast demo/demo.gif
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$(cd "${1:-$root/build/default}" && pwd)
NM=$BUILD/netmirror
CAPTURE_S=${CAPTURE_S:-25}
TOPO=$root/tests/topologies/02-home-services

if [ "$(id -u)" != 0 ]; then
	echo "the demo builds network namespaces: run it with sudo" >&2
	exit 1
fi
[ -x "$NM" ] || { echo "missing $NM: run make first" >&2; exit 1; }
for t in ip dnsmasq busybox avahi-daemon dig; do
	command -v "$t" >/dev/null || { echo "the demo needs $t" >&2; exit 1; }
done

export WORK
WORK=$(mktemp -d /tmp/netmirror-demo.XXXXXX)
chmod 755 "$WORK"
export TOOLS=$BUILD
# shellcheck source=../tests/netns/lib.sh
. "$root/tests/netns/lib.sh"
# shellcheck source=../tests/topologies/02-home-services/topo.sh
. "$TOPO/topo.sh"
cleanup() {
	teardown >/dev/null 2>&1
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

bold=$'\e[1m'
dim=$'\e[2m'
off=$'\e[0m'
say() { printf '\n%s# %s%s\n' "$dim" "$*" "$off"; sleep 1; }
# show the command as typed, then run it from the lab directory
run() {
	printf '%s$ %s%s\n' "$bold" "$*" "$off"
	sleep 0.6
	(cd "$WORK" && "$@")
}
netmirror() { "$NM" "$@"; }

say "A fake home network: gateway with DHCP/DNS, a NAS, a printer, a TV, two PCs."
say "Building it in network namespaces (this is not a real network)..."
topo_up >"$WORK/log/up.log" 2>&1 || { cat "$WORK/log/up.log"; exit 1; }
sleep 1

say "Capture passively from the observer for ${CAPTURE_S} s. Nothing is ever sent:"
say "the observer's TX counter is checked before and after."
tx0=$(obs_tx)
printf '%s$ netmirror capture -i obs0 -d %s -o home.pcapng%s\n' "$bold" "$CAPTURE_S" "$off"
(cd "$WORK" && nsx obs "$NM" capture -i obs0 -d "$CAPTURE_S" -o home.pcapng) &
cap=$!
sleep 1
topo_traffic >"$WORK/log/traffic.log" 2>&1
wait "$cap"
tx1=$(obs_tx)
echo "observer TX packets: before $tx0, after $tx1"

say "Infer the model: every deduction has a confidence and its evidence."
run netmirror infer home.pcapng -o home.model.json
teardown >/dev/null 2>&1

say "Show it (redacted: MACs, names and public addresses become pseudonyms)."
run netmirror show home.model.json --redact
sleep 3

say "Why is the gateway the gateway? The evidence, from the model:"
printf '%s$ netmirror show home.model.json --redact --json | ... gateway evidence%s\n' "$bold" "$off"
"$NM" show "$WORK/home.model.json" --redact --json |
	grep -A12 '"role": "gateway"' | grep -E '"(kind|detail|weight)"' | head -6
sleep 3

say "Export a containerlab lab, also redacted."
run netmirror export home.model.json --format containerlab --redact -o lab/ --name home
run ls lab lab/configs
run head -12 lab/LIMITATIONS.md
say "Deploy it with: cd lab && sudo ./setup-bridges.sh && sudo containerlab deploy"
sleep 2
