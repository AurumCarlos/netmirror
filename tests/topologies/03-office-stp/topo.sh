# 03-office-stp: an office LAN with managed and unmanaged switches.
#
#   inet ── fw (NAT gateway, static) ── core-sw (STP root, prio 4096)
#                                        ║  two cables: STP blocks one
#   srv1 (DHCP+DNS) ───────────────── acc-sw (STP, sends LLDP to obs)
#                                        ├── pc-101, pc-102 (DHCP)
#                                        ├── printer (static)
#                                        ├── dumb-sw (unmanaged, silent)
#                                        │     └── pc-103, pc-104 (DHCP)
#                                        └── obs (observer, ordinary port)
#
# The core switch never talks to the observer: it is only known as the root
# announced in acc-sw's BPDUs. dumb-sw sends nothing and cannot be detected.

topo_requires() { echo dnsmasq busybox; }

topo_up() {
	ns_add sw fw srv1 pc101 pc102 pc103 pc104 printer
	bridge core 1 02:00:00:03:0f:01
	nsx sw ip link set core type bridge priority 4096
	bridge acc 1 02:00:00:03:0f:02
	bridge dumb 0 02:00:00:03:0f:03
	trunk core acc
	trunk core acc
	trunk acc dumb
	port core fw lan0 02:00:00:03:00:01
	addr fw lan0 10.20.0.1/24
	internet fw wan0 203.0.113.2/24 203.0.113.1/24
	masquerade fw wan0
	port acc srv1 eth0 02:00:00:03:00:05
	addr srv1 eth0 10.20.0.5/24
	defroute srv1 10.20.0.1
	dhcpd srv1 eth0 10.20.0.100,10.20.0.199,8h 10.20.0.1 10.20.0.5 corp.example \
		--dhcp-host=02:00:00:03:01:01,10.20.0.101 --dhcp-host=02:00:00:03:01:02,10.20.0.102 \
		--dhcp-host=02:00:00:03:01:03,10.20.0.103 --dhcp-host=02:00:00:03:01:04,10.20.0.104
	port acc pc101 eth0 02:00:00:03:01:01
	port acc pc102 eth0 02:00:00:03:01:02
	port dumb pc103 eth0 02:00:00:03:01:03
	port dumb pc104 eth0 02:00:00:03:01:04
	port acc printer eth0 02:00:00:03:00:50
	addr printer eth0 10.20.0.50/24
	defroute printer 10.20.0.1
	observer acc
	# STP: let the ports reach forwarding (forward delay is 4 s)
	sleep 9
}

topo_traffic() {
	gen sw lldp-acc lldp -i "$OBS_PORT" --chassis 02:00:00:03:0f:02 --port "ge-0/0/7" \
		--port-desc "desk 7" --sysname acc-sw --sysdesc "Bench access switch" \
		--caps bridge --mgmt 10.20.0.3 --pvid 1 --interval 5
	dhcp_client pc101 eth0 pc-101 "MSFT 5.0"
	dhcp_client pc102 eth0 pc-102 "MSFT 5.0"
	dhcp_client pc103 eth0 pc-103
	dhcp_client pc104 eth0 pc-104
	wait_lease pc101
	wait_lease pc102
	wait_lease pc103
	wait_lease pc104
	browse pc101 www.example.com
	browse pc103 www.example.net
	pinger printer 10.20.0.5
	pinger pc104 10.20.0.50
}
