# 04-routed-ospf-vrrp: a routed site seen from a mirror (SPAN) port.
#
#   inet ── r1 (NAT, OSPF 1.1.1.1, VRRP master for 10.30.1.1) ─┐
#           r2 (OSPF 2.2.2.2, RIPv2) ──────────────────────────┼── br0 (SPAN to obs)
#           ws1 (static, web server :8080) ────────────────────┤
#           ws2 (static) ──────────────────────────────────────┘
#   r2 ── 10.30.2.0/24 ── db (static, web server :80)
#
# Hosts use the VRRP address 10.30.1.1 as gateway and a public DNS resolver.

topo_requires() { echo zebra ospfd ripd busybox; }

topo_up() {
	ns_add sw r1 r2 ws1 ws2 db
	bridge br0
	port br0 r1 lan0 02:00:00:04:00:02
	addr r1 lan0 10.30.1.2/24
	nsx r1 sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
	nsx r1 ip link add vrrp30 link lan0 type macvlan mode bridge
	nsx r1 ip link set vrrp30 address 00:00:5e:00:01:1e up
	addr r1 vrrp30 10.30.1.1/24
	internet r1 wan0 203.0.113.2/24 203.0.113.1/24
	masquerade r1 wan0
	port br0 r2 lan0 02:00:00:04:00:03
	addr r2 lan0 10.30.1.3/24
	forwarding r2
	wire r2 lan1 02:00:00:04:02:01 db eth0 02:00:00:04:02:10
	addr r2 lan1 10.30.2.1/24
	addr db eth0 10.30.2.10/24
	defroute db 10.30.2.1
	defroute r2 10.30.1.1
	port br0 ws1 eth0 02:00:00:04:00:10
	addr ws1 eth0 10.30.1.10/24
	defroute ws1 10.30.1.1
	port br0 ws2 eth0 02:00:00:04:00:11
	addr ws2 eth0 10.30.1.11/24
	defroute ws2 10.30.1.1
	for n in ws1 ws2 db; do echo "nameserver 198.51.100.53" >"/etc/netns/nm-$n/resolv.conf"; done
	observer_span br0
}

topo_traffic() {
	gen r1 vrrp-r1 vrrp -i lan0 --vrid 30 --prio 200 --src 10.30.1.2 --vip 10.30.1.1 --interval 1
	frr r1 "interface lan0
 ip ospf hello-interval 2
 ip ospf dead-interval 8
router ospf
 ospf router-id 1.1.1.1
 network 10.30.1.0/24 area 0
 default-information originate always"
	frr r2 "interface lan0
 ip ospf hello-interval 2
 ip ospf dead-interval 8
router ospf
 ospf router-id 2.2.2.2
 network 10.30.1.0/24 area 0
 network 10.30.2.0/24 area 0
router rip
 version 2
 network lan0
 redistribute connected
 timers basic 5 30 20"
	webserver ws1 10.30.1.10 8080
	webserver db 10.30.2.10 80
	sleep 2
	browse ws1 www.example.net
	browse ws2 www.example.com
	fetch ws2 http://10.30.1.10:8080/ http://10.30.2.10/
	pinger db 10.30.1.10
}
