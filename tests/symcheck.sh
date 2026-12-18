#!/bin/sh
# Static guarantees about the netmirror binary and sources:
#  - the binary imports no packet-transmission function (pcap_inject,
#    pcap_sendpacket, sendto, sendmsg, sendmmsg, send, connect);
#  - no source file calls system() or popen().
# The runtime guarantee (seccomp filter, TX counter) is tested elsewhere.
set -eu
bin=${1:?usage: symcheck.sh BINARY}
root=$(cd "$(dirname "$0")/.." && pwd)
fail=0
undef=$(nm -D --undefined-only "$bin" | awk '{print $NF}' | sed 's/@.*//')
for f in pcap_inject pcap_sendpacket sendto sendmsg sendmmsg send connect system popen; do
	if printf '%s\n' "$undef" | grep -qx "$f"; then
		echo "symcheck: $bin imports $f" >&2
		fail=1
	fi
done
if grep -nE '\b(system|popen)[[:space:]]*\(' "$root"/src/*.c "$root"/src/dissect/*.c; then
	echo "symcheck: system()/popen() call in src/" >&2
	fail=1
fi
[ $fail = 0 ] && echo "symcheck: no transmit or shell-out function in $bin"
exit $fail
