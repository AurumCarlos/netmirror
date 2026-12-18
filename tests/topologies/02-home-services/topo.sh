# 02-home-services: a home network full of chatty devices.
#
#   inet ── gw (NAT, DHCP+DNS) ── br0 ── macbook   (DHCP, mDNS host name)
#                                  ├── nas      (static, mDNS smb+http, NetBIOS)
#                                  ├── printer  (DHCP, mDNS ipp+printer)
#                                  ├── tv       (DHCP, SSDP MediaRenderer on :8008)
#                                  ├── winpc    (DHCP, TTL 128, NetBIOS, LLMNR)
#                                  └── obs      (observer, ordinary port)

topo_requires() { echo dnsmasq busybox avahi-daemon dig; }

topo_up() {
	ns_add sw gw macbook nas printer tv winpc
	bridge br0
	port br0 gw lan0 02:00:00:02:00:01
	addr gw lan0 192.168.50.1/24
	internet gw wan0 203.0.113.2/24 203.0.113.1/24
	masquerade gw wan0
	dhcpd gw lan0 192.168.50.100,192.168.50.199,12h 192.168.50.1 192.168.50.1 lan \
		--dhcp-host=02:00:00:02:00:10,192.168.50.110 \
		--dhcp-host=02:00:00:02:00:30,192.168.50.130 \
		--dhcp-host=02:00:00:02:00:40,192.168.50.140 \
		--dhcp-host=02:00:00:02:00:50,192.168.50.150
	port br0 macbook eth0 02:00:00:02:00:10
	port br0 nas eth0 02:00:00:02:00:20
	addr nas eth0 192.168.50.20/24
	defroute nas 192.168.50.1
	port br0 printer eth0 02:00:00:02:00:30
	port br0 tv eth0 02:00:00:02:00:40
	port br0 winpc eth0 02:00:00:02:00:50
	ttl winpc 128
	webserver nas 192.168.50.20 5000
	observer br0
}

topo_traffic() {
	mdns nas eth0 diskstation _smb._tcp:445 _http._tcp:5000:DiskStation-Web
	gen nas nbns-nas nbns --name DISKSTATION --ip 192.168.50.20 --bcast 192.168.50.255 \
		--file-server --count 3 --interval 5
	dhcp_client macbook eth0 macbook-air
	dhcp_client printer eth0 officejet
	dhcp_client tv eth0 bravia-tv
	dhcp_client winpc eth0 DESKTOP-7K2M "MSFT 5.0"
	wait_lease macbook
	wait_lease printer
	wait_lease tv
	wait_lease winpc
	mdns macbook eth0 macbook-air
	mdns printer eth0 officejet _ipp._tcp:631:OfficeJet-Pro _printer._tcp:515:OfficeJet-Pro
	webserver tv 192.168.50.140 8008
	gen tv ssdp-tv ssdp-notify --ip 192.168.50.140 --uuid 4d696e69-444c-164e-9d41-02000002004 \
		--type urn:schemas-upnp-org:device:MediaRenderer:1 \
		--location http://192.168.50.140:8008/ssdp/device-desc.xml \
		--server "Linux/4.9 UPnP/1.0 BRAVIA/1.0" --interval 6
	gen winpc nbns-winpc nbns --name DESKTOP-7K2M --ip 192.168.50.150 --bcast 192.168.50.255 \
		--count 3 --interval 4
	gen winpc llmnr-q llmnr-query --name oldnas --ip 192.168.50.150 --interval 7
	gen winpc llmnr-r llmnr-respond --name DESKTOP-7K2M --ip 192.168.50.150
	gen winpc ssdp-q ssdp-search --ip 192.168.50.150 --type ssdp:all --interval 9
	mdns_browse macbook
	browse macbook www.example.net
	browse winpc www.example.com
	fetch macbook http://192.168.50.20:5000/
}
