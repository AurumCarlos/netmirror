#!/bin/sh
# Offline end-to-end test: synthetic capture -> infer -> show (text, DOT,
# JSON, redacted) -> export (containerlab, GNS3), plus error handling.
# No privileges and no network needed.
#
#   tests/integration.sh BUILD_DIR
#
# NM_VALGRIND=1 runs every netmirror invocation under valgrind.
set -u
BUILD=${1:?usage: integration.sh BUILD_DIR}
NM=$BUILD/netmirror
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/nm-integ.XXXXXX")
trap 'rm -rf "$T"' EXIT
SALT=0123456789abcdef0123456789abcdef
fails=0
checks=0

if [ "${NM_VALGRIND:-0}" = 1 ]; then
	run() { valgrind -q --num-callers=50 --suppressions="$HERE/valgrind.supp" --error-exitcode=3 --leak-check=full --errors-for-leak-kinds=all --show-leak-kinds=all "$NM" "$@"; }
else
	run() { "$NM" "$@"; }
fi

ok() {
	checks=$((checks + 1))
	if eval "$2"; then
		echo "ok   $1"
	else
		echo "FAIL $1" >&2
		fails=$((fails + 1))
	fi
}

# expect STATUS DESCRIPTION netmirror-args...
expect() {
	want=$1
	what=$2
	shift 2
	run "$@" >"$T/out" 2>"$T/err"
	got=$?
	ok "$what (exit $want)" "[ $got = $want ]"
	[ "$got" = "$want" ] || { echo "  exit status $got" >&2; cat "$T/out" "$T/err" >&2; }
}

"$BUILD/mkpcap" "$T/syn.pcapng" || { echo "mkpcap failed" >&2; exit 1; }

expect 0 "infer" infer "$T/syn.pcapng" -o "$T/model.json" --salt "$SALT"
expect 0 "infer again" infer "$T/syn.pcapng" -o "$T/model2.json" --salt "$SALT"
ok "inference is deterministic" "cmp -s '$T/model.json' '$T/model2.json'"
ok "model is versioned" "grep -q '\"format\": \"netmirror-model\"' '$T/model.json' && grep -q '\"version\": 1' '$T/model.json'"

expect 0 "show" show "$T/model.json"
cp "$T/out" "$T/show.txt"
ok "show lists the subnet" "grep -q '192.168.1.0/24' '$T/show.txt'"
ok "show prints confidences" "grep -qE ' 0\.[0-9]{2}$' '$T/show.txt'"
ok "show names a DHCP server" "grep -q '^  dhcp ' '$T/show.txt'"

expect 0 "show --redact" show --redact "$T/model.json"
cp "$T/out" "$T/redacted.txt"
ok "redacted show has no original MAC" "! grep -qi 'aa:bb:cc:00:00:01\|00:11:22:33:44:55' '$T/redacted.txt'"
ok "redacted show has no original name" "! grep -qi 'nas-wd\|winpc\|sw-floor1' '$T/redacted.txt'"
ok "redacted show has no public address" "! grep -q '9\.9\.9\.9' '$T/redacted.txt'"
ok "redacted show keeps private addresses" "grep -q '192.168.1.0/24' '$T/redacted.txt'"
expect 0 "show --redact again" show --redact "$T/model.json"
ok "redaction is stable" "cmp -s '$T/out' '$T/redacted.txt'"

expect 0 "show --json --redact" show --json --redact "$T/model.json"
cp "$T/out" "$T/redacted.json"
ok "redacted JSON has no salt" "! grep -q redaction_salt '$T/redacted.json'"
ok "redacted JSON has no original MAC" "! grep -qi 'aa:bb:cc:00:00:01' '$T/redacted.json'"
expect 0 "redacted model can be shown" show "$T/redacted.json"
expect 1 "a redacted model cannot be redacted again" show --redact "$T/redacted.json"

expect 0 "show --dot" show "$T/model.json" --dot "$T/model.dot"
ok "DOT output is a graph" "head -1 '$T/model.dot' | grep -q '^graph'"

expect 0 "export containerlab" export "$T/model.json" --format containerlab -o "$T/clab" --name itest
ok "clab topology written" "[ -s '$T/clab/topology.clab.yml' ]"
ok "clab has a bridge per segment" "grep -q 'kind: bridge' '$T/clab/topology.clab.yml'"
ok "clab has an FRR router" "grep -q 'frrouting/frr' '$T/clab/topology.clab.yml'"
ok "clab has a dnsmasq config" "ls '$T'/clab/configs/*/dnsmasq.conf >/dev/null 2>&1"
ok "clab LIMITATIONS.md written" "grep -q '^# Limitations' '$T/clab/LIMITATIONS.md'"
ok "clab bridge script is valid sh" "sh -n '$T/clab/setup-bridges.sh'"
for s in "$T"/clab/configs/*/start.sh; do
	ok "valid sh: ${s#"$T"/}" "sh -n '$s'"
done

expect 0 "export --redact containerlab" export "$T/model.json" --format clab -o "$T/clab-r" --redact --name itest
ok "redacted lab has no original MAC" "! grep -rqi 'aa:bb:cc:00:00:01\|00:11:22:33:44:55' '$T/clab-r'"
ok "redacted lab has no original name" "! grep -rqi 'nas-wd\|winpc' '$T/clab-r'"

expect 0 "export gns3" export "$T/model.json" --format gns3 -o "$T/gns3" --name itest
ok "gns3 project written" "[ -s '$T/gns3/itest.gns3' ]"
ok "gns3 project is revision 9" "grep -q '\"revision\": 9' '$T/gns3/itest.gns3'"
if command -v python3 >/dev/null; then
	ok "gns3 project is valid JSON" "python3 -c 'import json,sys; json.load(open(sys.argv[1]))' '$T/gns3/itest.gns3'"
fi

# errors are reported, not crashed on
expect 1 "infer on a missing file" infer "$T/nope.pcapng" -o "$T/x.json"
printf 'garbage' >"$T/garbage.json"
expect 1 "show on invalid JSON" show "$T/garbage.json"
printf '{"format":"other","version":1}' >"$T/other.json"
expect 1 "show on a foreign JSON document" show "$T/other.json"
printf '{"format":"netmirror-model","version":99,"entities":[]}' >"$T/future.json"
expect 1 "show on a future model version" show "$T/future.json"
expect 2 "export with a bad lab name" export "$T/model.json" --format clab -o "$T/bad" --name 'a b'
expect 1 "export to an unknown format" export "$T/model.json" --format visio -o "$T/bad"
expect 2 "unknown command" frobnicate
expect 0 "help" help
expect 0 "version" version
if [ "$(id -u)" != 0 ]; then
	expect 1 "capture without CAP_NET_RAW" capture -i lo -d 1 -o "$T/c.pcapng"
	ok "capture error explains setcap" "grep -q setcap '$T/err'"
fi

echo "$checks checks, $fails failures"
[ $fails = 0 ]
