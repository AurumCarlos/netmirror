# Helpers for the namespace test bench. Sourced by tests/netns/run.sh and by
# each tests/topologies/*/topo.sh. Requires bash, root, iproute2.
#
# Conventions
#   - every namespace is named "nm-<name>"; nsx <name> CMD runs CMD inside it
#   - all bridges live in the "sw" namespace
#   - the observer is the namespace "obs" with interface obs0, no address,
#     IPv6 disabled: any packet it transmits can only come from netmirror
#   - background processes are recorded in $WORK/pids and killed on teardown

NM_PFX=nm-
: "${WORK:?WORK must be set}"
: "${TOOLS:?TOOLS must be set}"
LOGS=$WORK/log
STATE=$WORK/state
mkdir -p "$LOGS" "$STATE"
NM_PORTN=0

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

nsx() {
	local n=$1
	shift
	ip netns exec "$NM_PFX$n" "$@"
}

ns_add() {
	local n
	for n in "$@"; do
		ip netns add "$NM_PFX$n"
		mkdir -p "/etc/netns/$NM_PFX$n"
		: >"/etc/netns/$NM_PFX$n/resolv.conf"
		nsx "$n" ip link set lo up
		if [ -e /proc/sys/net/ipv6 ]; then
			nsx "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
			nsx "$n" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
		fi
		echo "$n" >>"$WORK/namespaces"
	done
}

# bridge NAME [stp] [MAC]  -- a Linux bridge in the switch namespace
bridge() {
	local name=$1 stp=${2:-0} mac=${3:-}
	nsx sw ip link add "$name" type bridge stp_state "$stp" forward_delay 400 hello_time 200 \
		ageing_time 30000
	[ -n "$mac" ] && nsx sw ip link set "$name" address "$mac"
	nsx sw ip link set "$name" up
}

# port BRIDGE NS IF MAC  -- plug interface IF of namespace NS into BRIDGE;
# the switch-side interface name is left in $PORT
port() {
	local br=$1 ns=$2 ifname=$3 mac=$4
	NM_PORTN=$((NM_PORTN + 1))
	local p="p$NM_PORTN"
	ip link add "$p" netns "${NM_PFX}sw" type veth peer name "$ifname" netns "$NM_PFX$ns"
	[ -n "$mac" ] && nsx "$ns" ip link set "$ifname" address "$mac"
	nsx sw ip link set "$p" master "$br"
	nsx sw ip link set "$p" up
	nsx "$ns" ip link set "$ifname" up
	PORT=$p
}

# trunk BRIDGE_A BRIDGE_B  -- cable between two bridges of the switch namespace
trunk() {
	NM_PORTN=$((NM_PORTN + 1))
	local a="p${NM_PORTN}a" b="p${NM_PORTN}b"
	nsx sw ip link add "$a" type veth peer name "$b"
	nsx sw ip link set "$a" master "$1"
	nsx sw ip link set "$b" master "$2"
	nsx sw ip link set "$a" up
	nsx sw ip link set "$b" up
}

# wire NS1 IF1 MAC1 NS2 IF2 MAC2  -- point-to-point cable
wire() {
	ip link add "$2" netns "$NM_PFX$1" type veth peer name "$5" netns "$NM_PFX$4"
	[ -n "$3" ] && nsx "$1" ip link set "$2" address "$3"
	[ -n "$6" ] && nsx "$4" ip link set "$5" address "$6"
	nsx "$1" ip link set "$2" up
	nsx "$4" ip link set "$5" up
}

addr() { nsx "$1" ip addr add "$3" dev "$2"; }
defroute() { nsx "$1" ip route replace default via "$2"; }
route() { nsx "$1" ip route replace "$2" via "$3"; }
forwarding() { nsx "$1" sysctl -qw net.ipv4.ip_forward=1; }
ttl() { nsx "$1" sysctl -qw net.ipv4.ip_default_ttl="$2"; }
masquerade() {
	forwarding "$1"
	nsx "$1" iptables -t nat -A POSTROUTING -o "$2" -j MASQUERADE
}

# bg NS NAME CMD...  -- run CMD in the background inside NS
bg() {
	local n=$1 name=$2
	shift 2
	ip netns exec "$NM_PFX$n" "$@" >"$LOGS/$name.log" 2>&1 &
	echo $! >>"$WORK/pids"
}

# observer BRIDGE [MAC]  -- the capture point, on an ordinary switch port
observer() {
	ns_add obs
	port "$1" obs obs0 "${2:-02:0b:5e:00:00:01}"
	OBS_PORT=$PORT
}

# observer_span BRIDGE [MAC]  -- capture point on a mirror (SPAN) port: every
# frame entering BRIDGE through any other port is copied to it
observer_span() {
	observer "$@"
	local p
	for p in $(nsx sw ls /sys/class/net/"$1"/brif); do
		[ "$p" = "$OBS_PORT" ] && continue
		nsx sw tc qdisc add dev "$p" handle ffff: ingress
		nsx sw tc filter add dev "$p" parent ffff: protocol all u32 match u32 0 0 \
			action mirred egress mirror dev "$OBS_PORT"
	done
}

obs_tx() { nsx obs cat /sys/class/net/obs0/statistics/tx_packets; }

# ------------------------------------------------------------ services ---

# internet NS IF WAN_IP/LEN INET_IP/LEN: a namespace standing for the
# Internet, cabled to interface IF of namespace NS, which gets WAN_IP. Serves
# DNS on 198.51.100.53 (example.net, example.com) and HTTP on 198.51.100.80.
internet() {
	local ns=$1 ifname=$2 wan=$3 inet_ip=$4
	ns_add inet
	wire "$ns" "$ifname" "" inet eth0 02:1e:00:00:00:01
	addr "$ns" "$ifname" "$wan"
	defroute "$ns" "${inet_ip%/*}"
	addr inet eth0 "$inet_ip"
	addr inet lo 198.51.100.53/32
	addr inet lo 198.51.100.80/32
	forwarding inet
	mkdir -p "$WORK/www"
	echo "hello from the bench" >"$WORK/www/index.html"
	bg inet inet-dns dnsmasq --no-daemon --conf-file=/dev/null --user=root --no-hosts \
		--no-resolv --pid-file= --listen-address=198.51.100.53 --bind-interfaces \
		--address=/example.net/198.51.100.80 --address=/example.com/198.51.100.80 \
		--log-facility=-
	bg inet inet-http busybox httpd -f -p 198.51.100.80:80 -h "$WORK/www"
}

# dhcpd NS IF RANGE ROUTER DNS DOMAIN [extra dnsmasq args...]
# DHCP and DNS server (dnsmasq); DNS forwards to the bench Internet.
dhcpd() {
	local ns=$1 ifname=$2 range=$3 router=$4 dns=$5 domain=$6
	shift 6
	bg "$ns" "dnsmasq-$ns-$ifname" dnsmasq --no-daemon --conf-file=/dev/null --user=root \
		--no-hosts --pid-file= --interface="$ifname" --bind-interfaces --except-interface=lo \
		--dhcp-range="$range" --dhcp-option=option:router,"$router" \
		--dhcp-option=option:dns-server,"$dns" --domain="$domain" --local="/$domain/" \
		--dhcp-authoritative --dhcp-leasefile="$STATE/$ns-$ifname.leases" \
		--no-resolv --server=198.51.100.53 --log-dhcp --log-queries --log-facility=- "$@"
}

# dhcp_client NS IF HOSTNAME [VENDOR_CLASS]  -- busybox udhcpc, keeps running
dhcp_client() {
	local ns=$1 ifname=$2 host=$3 vendor=${4:-}
	local script=$WORK/udhcpc.sh
	if [ ! -x "$script" ]; then
		cat >"$script" <<'EOF'
#!/bin/sh
# udhcpc event script for the bench
case "$1" in
deconfig)
	ip addr flush dev "$interface"
	ip link set "$interface" up
	;;
bound|renew)
	ip addr flush dev "$interface"
	ip addr add "$ip/$mask" broadcast + dev "$interface"
	[ -n "$router" ] && ip route replace default via "${router%% *}" dev "$interface"
	: >/etc/resolv.conf
	for d in $dns; do echo "nameserver $d" >>/etc/resolv.conf; done
	echo "$ip" >"$NM_STATE.ip"
	;;
esac
exit 0
EOF
		chmod 755 "$script"
	fi
	local args=(-f -i "$ifname" -s "$script" -x "hostname:$host" -B -t 10 -T 2)
	[ -n "$vendor" ] && args+=(-V "$vendor")
	NM_STATE=$STATE/$ns bg "$ns" "udhcpc-$ns" env NM_STATE="$STATE/$ns" busybox udhcpc "${args[@]}"
}

# wait_lease NS [TIMEOUT]
wait_lease() {
	local i
	for i in $(seq 1 $((${2:-20} * 4))); do
		[ -s "$STATE/$1.ip" ] && return 0
		sleep 0.25
	done
	log "warning: $1 got no DHCP lease"
	return 1
}

# browse NS NAME...  -- a user: resolves names and fetches pages, forever
browse() {
	local ns=$1
	shift
	bg "$ns" "browse-$ns" bash -c '
		while :; do
			for n in "$@"; do
				busybox nslookup "$n" >/dev/null 2>&1
				busybox wget -q -T 2 -O /dev/null "http://$n/" 2>/dev/null
			done
			sleep $((RANDOM % 3 + 2))
		done' browse "$@"
}

# pinger NS TARGET...  -- light periodic traffic to fixed addresses
pinger() {
	local ns=$1
	shift
	bg "$ns" "ping-$ns" bash -c '
		while :; do
			for t in "$@"; do busybox ping -c 1 -W 1 "$t" >/dev/null 2>&1; done
			sleep $((RANDOM % 4 + 2))
		done' ping "$@"
}

# webserver NS IP PORT  -- busybox httpd (a TCP service to discover)
webserver() {
	mkdir -p "$WORK/www"
	[ -e "$WORK/www/index.html" ] || echo "bench" >"$WORK/www/index.html"
	bg "$1" "httpd-$1-$3" busybox httpd -f -p "$2:$3" -h "$WORK/www"
}

# fetch NS URL...  -- periodic HTTP client
fetch() {
	local ns=$1
	shift
	bg "$ns" "fetch-$ns" bash -c '
		while :; do
			for u in "$@"; do busybox wget -q -T 2 -O /dev/null "$u" 2>/dev/null; done
			sleep $((RANDOM % 4 + 3))
		done' fetch "$@"
}

# mdns NS IF HOSTNAME [SERVICE_TYPE:PORT[:INSTANCE]]...  -- avahi-daemon
mdns() {
	local ns=$1 ifname=$2 host=$3
	shift 3
	local d=$STATE/avahi-$ns
	mkdir -p "$d/services" "$d/run"
	cat >"$d/avahi-daemon.conf" <<EOF
[server]
host-name=$host
use-ipv4=yes
use-ipv6=no
enable-dbus=no
allow-interfaces=$ifname
ratelimit-interval-usec=1000000
ratelimit-burst=1000
[wide-area]
enable-wide-area=no
[publish]
publish-workstation=no
publish-hinfo=no
[reflector]
[rlimits]
EOF
	local s i=0
	for s in "$@"; do
		local type=${s%%:*} rest=${s#*:}
		local p=${rest%%:*} inst=$host
		[ "$rest" != "$p" ] && inst=${rest#*:}
		i=$((i + 1))
		cat >"$d/services/s$i.service" <<EOF
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group><name>$inst</name>
<service><type>$type</type><port>$p</port></service></service-group>
EOF
	done
	mkdir -p /run/avahi-daemon /etc/avahi/services
	bg "$ns" "avahi-$ns" unshare -m --propagation private sh -c '
		mount -t tmpfs none /run/avahi-daemon &&
		mount --bind "$1/services" /etc/avahi/services &&
		exec avahi-daemon -f "$1/avahi-daemon.conf" --no-chroot --no-rlimits --no-drop-root' \
		avahi "$d"
}

# mdns_browse NS  -- a host browsing DNS-SD services now and then
mdns_browse() {
	bg "$1" "mdns-browse-$1" bash -c '
		while :; do
			dig +tries=1 +time=1 -p 5353 @224.0.0.251 _services._dns-sd._udp.local PTR >/dev/null 2>&1
			sleep $((RANDOM % 5 + 8))
		done'
}

# frr NS ROUTER_ID CONFIG_BODY  -- zebra + ospfd/ripd as needed
frr() {
	local ns=$1 body=$2
	local d=/run/nmbench-frr/$ns
	mkdir -p "$d" "/var/run/frr/$NM_PFX$ns"
	chmod 755 /run/nmbench-frr
	printf 'frr defaults traditional\nhostname %s\nlog stdout\n%s\n' "$ns" "$body" >"$d/frr.conf"
	: >"$d/vtysh.conf"
	chown -R frr:frr "$d" "/var/run/frr/$NM_PFX$ns"
	chown frr:frr /var/run/frr   # as packaged; recreated as root if the service removed it
	local daemons="zebra"
	# FRR >= 9: mgmtd holds the configuration of its back-end daemons
	[ -x /usr/lib/frr/mgmtd ] && daemons="mgmtd zebra"
	case $body in *"router ospf"*) daemons="$daemons ospfd" ;; esac
	case $body in *"router rip"*) daemons="$daemons ripd" ;; esac
	local dm cf
	for dm in $daemons; do
		# mgmtd back-ends (ripd in FRR 10, ...) take no configuration file
		cf=()
		/usr/lib/frr/$dm --help 2>&1 | grep -q -- '--config_file' && cf=(-f "$d/frr.conf")
		# pid files directly in /var/run/frr: on GitHub's Ubuntu runners
		# (FRR 10.5) ospfd and ripd were refused them in any subdirectory
		bg "$ns" "frr-$ns-$dm" /usr/lib/frr/$dm -N "$NM_PFX$ns" -u frr -g frr "${cf[@]}" \
			-i "/var/run/frr/$NM_PFX$ns-$dm.pid" --log stdout
		sleep 0.5
	done
	if [ -x /usr/lib/frr/mgmtd ]; then
		# hand the configuration to every daemon (idempotent for the others)
		sleep 1
		nsx "$ns" vtysh -N "$NM_PFX$ns" -f "$d/frr.conf" >"$LOGS/frr-$ns-vtysh.log" 2>&1 || true
	fi
}

# gen NS NAME ARGS...  -- nmgen in the background
gen() {
	local ns=$1 name=$2
	shift 2
	bg "$ns" "gen-$name" "$TOOLS/nmgen" "$@"
}

# ------------------------------------------------------------ teardown ---

teardown() {
	local p n
	if [ -f "$WORK/pids" ]; then
		while read -r p; do kill "$p" 2>/dev/null; done <"$WORK/pids"
	fi
	if [ -f "$WORK/namespaces" ]; then
		for n in $(cat "$WORK/namespaces"); do
			for p in $(ip netns pids "$NM_PFX$n" 2>/dev/null); do kill "$p" 2>/dev/null; done
		done
		sleep 0.5
		for n in $(cat "$WORK/namespaces"); do
			for p in $(ip netns pids "$NM_PFX$n" 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
			ip netns del "$NM_PFX$n" 2>/dev/null
			rm -rf "/etc/netns/$NM_PFX$n" "/run/nmbench-frr/$n" "/var/run/frr/$NM_PFX$n"
		done
	fi
	rm -f "$WORK/pids" "$WORK/namespaces"
	wait 2>/dev/null
}
