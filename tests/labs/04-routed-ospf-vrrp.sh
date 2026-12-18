# Checks for the lab exported from 04-routed-ospf-vrrp (sourced by run.sh).
lab_checks() {
	sleep 25
	t "OSPF adjacency router-2 <-> router-3 is Full" sh -c "docker exec clab-$LAB-router-2 vtysh -c 'show ip ospf neighbor' | grep -q Full"
	t "router-2 learns the stub prefix 10.30.2.x by OSPF" sh -c "docker exec clab-$LAB-router-2 vtysh -c 'show ip route ospf' | grep -q 'O>\* 10.30.2'"
	t "router-3 learns the default route by OSPF" sh -c "docker exec clab-$LAB-router-3 vtysh -c 'show ip route 0.0.0.0/0' | grep -q ospf"
	t "router-2 is VRRP master for group 30" sh -c "docker exec clab-$LAB-router-2 vtysh -c 'show vrrp 30' | grep -q 'Status (v4) *Master'"
	for n in host-10 host-11; do
		t "$n pings the VRRP address 10.30.1.1" on "$n" ping -c 2 -W 2 10.30.1.1
		t "$n reaches 10.30.2.1 behind router-3" on "$n" ping -c 2 -W 2 10.30.2.1
		t "$n fetches a page beyond the gateway" sh -c "docker exec clab-$LAB-$n wget -q -T 3 -O - http://198.18.0.2/ | grep -q internet"
	done
	t "host-11 fetches host-10's service on tcp/8080" sh -c "docker exec clab-$LAB-host-11 wget -q -T 3 -O - http://10.30.1.10:8080/ | grep -q host-10"
}
