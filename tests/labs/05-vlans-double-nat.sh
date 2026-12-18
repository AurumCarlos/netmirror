# Checks for the lab exported from 05-vlans-double-nat (sourced by run.sh).
lab_checks() {
	sleep 25
	for x in work-laptop:10:dhcp-1 gaming-pc:10:dhcp-1 ipcam-01:20:dhcp-2 speaker:20:dhcp-2; do
		n=${x%%:*}
		r=${x#*:}
		v=${r%%:*}
		srv=${r#*:}
		t "$n got a DHCP lease in VLAN $v" sh -c "docker exec clab-$LAB-$n ip addr show eth1 | grep -q 'inet 192.168.$v.'"
		t "$n lease came from $srv" sh -c "docker exec clab-$LAB-$srv grep -q 'DHCPACK(eth1).* $n' /var/log/dnsmasq.log"
		t "$n resolves its own name" sh -c "docker exec clab-$LAB-$n nslookup $n | grep -q 'Address: 192.168.$v.'"
		t "$n pings its gateway" on "$n" ping -c 2 -W 2 "192.168.$v.1"
		t "$n fetches a page beyond the gateway" sh -c "docker exec clab-$LAB-$n wget -q -T 3 -O - http://example.org/ | grep -q internet"
	done
	t "VLAN 10 reaches VLAN 20 through router-1" on work-laptop ping -c 2 -W 2 192.168.20.50
}
