# 01-home-basic: the simplest home network.
#
#   inet ── gw (NAT, DHCP+DNS dnsmasq) ── br0 ── laptop, phone, tv (DHCP)
#                                          ├── nas (static address)
#                                          └── obs (observer, ordinary port)
#
# The observer sits on an ordinary switch port: it only sees broadcast,
# multicast and flooded frames, like a laptop plugged into a home router.

topo_requires() { echo dnsmasq busybox; }

topo_up() {
	ns_add sw gw laptop phone tv nas
	bridge br0
	port br0 gw lan0 02:00:00:01:00:01
	addr gw lan0 192.168.1.1/24
	internet gw wan0 203.0.113.2/24 203.0.113.1/24
	masquerade gw wan0
	dhcpd gw lan0 192.168.1.100,192.168.1.199,12h 192.168.1.1 192.168.1.1 home.lan \
		--dhcp-host=02:00:00:01:00:10,192.168.1.110 \
		--dhcp-host=02:00:00:01:00:11,192.168.1.111 \
		--dhcp-host=02:00:00:01:00:12,192.168.1.112
	port br0 laptop eth0 02:00:00:01:00:10
	port br0 phone eth0 02:00:00:01:00:11
	port br0 tv eth0 02:00:00:01:00:12
	port br0 nas eth0 02:00:00:01:00:20
	addr nas eth0 192.168.1.20/24
	defroute nas 192.168.1.1
	webserver nas 192.168.1.20 80
	observer br0
}

topo_traffic() {
	dhcp_client laptop eth0 laptop "MSFT 5.0"
	sleep 0.5
	dhcp_client phone eth0 pixel-7 "android-dhcp-14"
	sleep 0.5
	dhcp_client tv eth0 living-tv
	wait_lease laptop
	wait_lease phone
	wait_lease tv
	browse laptop www.example.net example.com
	browse phone www.example.com
	pinger tv 192.168.1.1
	pinger nas 192.168.1.1 198.51.100.80
	fetch laptop http://192.168.1.20/
}
