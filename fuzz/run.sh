#!/bin/sh
# Runs every libFuzzer target for FUZZ_SECONDS (default 60) on its seed
# corpus. Crashes are written to fuzz/crash-* and make the script fail.
set -eu
build=$1
shift
secs=${FUZZ_SECONDS:-60}
here=$(cd "$(dirname "$0")" && pwd)
status=0
for t in "$@"; do
	name=${t#fuzz_}
	corpus="$here/corpus-$name"
	mkdir -p "$corpus"
	seeds="$here/seeds/$name"
	[ -d "$seeds" ] || seeds=
	echo "== $t ($secs s)"
	if ! "$build/$t" -max_total_time="$secs" -max_len=4096 -timeout=10 -rss_limit_mb=2048 \
		-print_final_stats=1 -artifact_prefix="$here/crash-$name-" \
		"$corpus" ${seeds:+"$seeds"} 2>"$here/$name.log"; then
		echo "   FAILED, see fuzz/$name.log"
		status=1
	fi
	grep -E "stat::number_of_executed_units|cov:" "$here/$name.log" | tail -2 | sed 's/^/   /'
done
exit $status
