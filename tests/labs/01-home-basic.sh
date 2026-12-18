# Checks for the lab exported from 01-home-basic (sourced by run.sh).
lab_checks() {
	sleep 20
	for n in laptop pixel-7 living-tv; do
		t "$n got a DHCP lease" sh -c "docker exec clab-$LAB-$n ip addr show eth1 | grep -q 'inet 192.168.1.'"
		t "$n lease came from dnsmasq" sh -c "docker exec clab-$LAB-dhcp-1 grep -q 'DHCPACK(eth1).* $n' /var/log/dnsmasq.log"
		t "$n resolves laptop" sh -c "docker exec clab-$LAB-$n nslookup laptop | grep -q 'Address: 192.168.1.'"
		t "$n pings the gateway" on "$n" ping -c 2 -W 2 192.168.1.1
		t "$n fetches a page beyond the gateway" sh -c "docker exec clab-$LAB-$n wget -q -T 3 -O - http://example.com/ | grep -q internet"
	done
	t "router-1 default route goes to the uplink" sh -c "docker exec clab-$LAB-router-1 ip route show default | grep -q 198.18.0.2"
}
