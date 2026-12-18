#!/bin/sh
# Deploys containerlab labs exported from the namespace bench's models and
# checks that they work: DHCP leases from dnsmasq, name resolution, the
# gateway, routing protocols, the Internet stub.
#
#   tests/labs/run.sh BUILD [TOPOLOGY...]
#
# Needs root, docker, containerlab, and the models of a previous
# `make check-netns` run (BUILD/netns/<topology>/model.json).
# NM_HOST_IMAGE, NM_FRR_IMAGE and NM_DHCP_IMAGE override the images
# (the default DHCP image installs dnsmasq with apk at start, which needs
# the Internet). CLAB overrides the containerlab binary. KEEP=1 leaves the
# last lab running.
set -u
BUILD=${1:?usage: run.sh BUILD [TOPOLOGY...]}
shift
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=$(cd "$BUILD" && pwd)
NM=$BUILD/netmirror
CLAB=${CLAB:-containerlab}
[ $# -gt 0 ] || set -- 01-home-basic 04-routed-ospf-vrrp 05-vlans-double-nat

if [ "$(id -u)" -ne 0 ]; then echo "run.sh: needs root" >&2; exit 77; fi
for t in docker "$CLAB"; do
	command -v "$t" >/dev/null 2>&1 || { echo "run.sh: $t not found, skipping" >&2; exit 77; }
done

total_ok=0
total_bad=0
ok=0
bad=0
# t DESCRIPTION COMMAND...: one check
t() {
	desc=$1
	shift
	if "$@" >/dev/null 2>&1; then
		echo "  PASS $desc"
		ok=$((ok + 1))
	else
		echo "  FAIL $desc"
		bad=$((bad + 1))
	fi
}
# on NODE COMMAND...: run inside a lab node
on() {
	node=$1
	shift
	docker exec "clab-$LAB-$node" "$@"
}

for topo in "$@"; do
	model=$BUILD/netns/$topo/model.json
	checks=$HERE/$topo.sh
	if [ ! -f "$model" ] || [ ! -f "$checks" ]; then
		echo "== $topo: no model (run make check-netns first) or no checks, skipped"
		continue
	fi
	LAB=nm$(echo "$topo" | cut -c1-2)
	dir=$BUILD/labs/$topo
	rm -rf "$dir"
	echo "== $topo -> $dir"
	"$NM" export "$model" --format containerlab -o "$dir" --name "$LAB" || { total_bad=$((total_bad + 1)); continue; }
	(cd "$dir" && ./setup-bridges.sh) || { total_bad=$((total_bad + 1)); continue; }
	if ! (cd "$dir" && "$CLAB" deploy -t topology.clab.yml >deploy.log 2>&1); then
		echo "  FAIL deploy (see $dir/deploy.log)"
		total_bad=$((total_bad + 1))
	else
		ok=0
		bad=0
		. "$checks"
		lab_checks
		echo "  $topo: $ok passed, $bad failed"
		total_ok=$((total_ok + ok))
		total_bad=$((total_bad + bad))
	fi
	if [ "${KEEP:-0}" != 1 ]; then
		(cd "$dir" && "$CLAB" destroy -t topology.clab.yml --cleanup >/dev/null 2>&1; ./teardown-bridges.sh)
	fi
done
echo "labs: $total_ok checks passed, $total_bad failed"
[ "$total_bad" -eq 0 ]
