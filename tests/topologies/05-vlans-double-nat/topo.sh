# 05-vlans-double-nat: two VLANs on a trunk, behind a double NAT.
#
#   inet ── box (ISP box: NAT, DNS 192.168.0.1) ── 192.168.0.0/24 ── r1
#   r1 (NAT again, DHCP for both VLANs, same MAC on both legs)
#     ├── VLAN 10 "users" 192.168.10.0/24: work-laptop, gaming-pc (DHCP)
#     └── VLAN 20 "iot"   192.168.20.0/24: ipcam-01 (SSDP), speaker (mDNS), plug (static)
#   obs: on a trunk port carrying both VLANs tagged (userspace tagging, vlanbr)
#
# DHCP hands out the ISP box as DNS server: a private resolver that is not on
# any observed subnet, the trace a double NAT leaves.

topo_requires() { echo dnsmasq busybox avahi-daemon; }

topo_up() {
	ns_add sw box r1 laptop gaming cam speaker plug
	bridge br10
	bridge br20
	# ISP box and the Internet
	wire box lan0 02:00:00:05:0b:01 r1 wan0 02:00:00:05:00:02
	addr box lan0 192.168.0.1/24
	internet box wan0 203.0.113.2/24 203.0.113.1/24
	masquerade box wan0
	bg box dnsmasq-box dnsmasq --no-daemon --conf-file=/dev/null --user=root --no-hosts \
		--pid-file= --interface=lan0 --bind-interfaces --no-resolv --server=198.51.100.53 \
		--log-facility=-
	addr r1 wan0 192.168.0.2/24
	defroute r1 192.168.0.1
	masquerade r1 wan0
	# r1, one leg per VLAN, same MAC like a router-on-a-stick
	port br10 r1 eth10 02:00:00:05:00:01
	port br20 r1 eth20 02:00:00:05:00:01
	addr r1 eth10 192.168.10.1/24
	addr r1 eth20 192.168.20.1/24
	dhcpd r1 eth10 192.168.10.100,192.168.10.199,12h 192.168.10.1 192.168.0.1 home.arpa \
		--dhcp-host=02:00:00:05:10:10,192.168.10.110 --dhcp-host=02:00:00:05:10:11,192.168.10.111
	dhcpd r1 eth20 192.168.20.100,192.168.20.199,12h 192.168.20.1 192.168.0.1 home.arpa \
		--dhcp-host=02:00:00:05:20:10,192.168.20.110 --dhcp-host=02:00:00:05:20:11,192.168.20.111
	port br10 laptop eth0 02:00:00:05:10:10
	port br10 gaming eth0 02:00:00:05:10:11
	ttl gaming 128
	port br20 cam eth0 02:00:00:05:20:10
	port br20 speaker eth0 02:00:00:05:20:11
	port br20 plug eth0 02:00:00:05:20:50
	addr plug eth0 192.168.20.50/24
	defroute plug 192.168.20.1
	# trunk to the observer
	ns_add obs
	nsx sw ip link add v10a type veth peer name v10b
	nsx sw ip link add v20a type veth peer name v20b
	nsx sw ip link set v10b master br10
	nsx sw ip link set v20b master br20
	ip link add trk netns nm-sw type veth peer name obs0 netns nm-obs
	nsx obs ip link set obs0 address 02:0b:5e:00:00:01
	for i in v10a v10b v20a v20b trk; do nsx sw ip link set "$i" up; done
	nsx obs ip link set obs0 up
	bg sw vlanbr "$TOOLS/vlanbr" trk v10a:10 v20a:20
}

topo_traffic() {
	dhcp_client laptop eth0 work-laptop "MSFT 5.0"
	dhcp_client gaming eth0 gaming-pc "MSFT 5.0"
	dhcp_client cam eth0 ipcam-01
	dhcp_client speaker eth0 speaker
	for n in laptop gaming cam speaker; do wait_lease "$n"; done
	gen gaming nbns-gaming nbns --name GAMING-PC --ip 192.168.10.111 --bcast 192.168.10.255 \
		--count 3 --interval 4
	webserver cam 192.168.20.110 80
	gen cam ssdp-cam ssdp-notify --ip 192.168.20.110 --uuid 2f402f80-da50-11e1-9b23-020000052010 \
		--type urn:schemas-upnp-org:device:Basic:1 --location http://192.168.20.110:80/desc.xml \
		--interval 6
	mdns speaker eth0 speaker _googlecast._tcp:8009:Kitchen-Speaker
	browse laptop www.example.net
	browse gaming www.example.com
	pinger plug 192.168.20.1 198.51.100.80
	pinger cam 192.168.20.1
}
