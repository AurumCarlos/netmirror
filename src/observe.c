#include "observe.h"

#include <stdlib.h>
#include <string.h>

const char *const name_src_str[NS_COUNT] = {
	"dhcp", "dhcp-fqdn", "mdns", "netbios", "llmnr", "dns", "dns-ptr", "lldp", "cdp",
};
const char *const svc_src_str[SS_COUNT] = { "dns-sd", "ssdp", "tcp-synack", "netbios" };
const char *const proto_str[P_COUNT] = {
	"ethernet", "arp", "ipv4", "ipv6", "icmpv6", "udp", "tcp", "dhcp", "dns", "mdns",
	"llmnr", "netbios-ns", "ssdp", "stp", "lldp", "cdp", "ospf", "rip", "vrrp",
};

void seen_hit(struct seen *s, double ts)
{
	if (s->count == 0 || ts < s->first)
		s->first = ts;
	if (s->count == 0 || ts > s->last)
		s->last = ts;
	if (s->count < UINT32_MAX)
		s->count++;
}

void seen_merge(struct seen *d, const struct seen *s)
{
	if (!s->count)
		return;
	if (!d->count || s->first < d->first)
		d->first = s->first;
	if (!d->count || s->last > d->last)
		d->last = s->last;
	uint64_t c = (uint64_t)d->count + s->count;
	d->count = c > UINT32_MAX ? UINT32_MAX : (uint32_t)c;
}

void obs_init(struct obs *o)
{
	memset(o, 0, sizeof(*o));
	hmap_init(&o->st_idx);
	hmap_init(&o->ip4_idx);
	hmap_init(&o->ip6_idx);
	hmap_init(&o->fact_idx);
}

void obs_free(struct obs *o)
{
	for (int i = 0; i < o->nfiles; i++)
		free(o->files[i]);
	VEC_FREE(o->st);
	VEC_FREE(o->ip4);
	VEC_FREE(o->ip6);
	VEC_FREE(o->names);
	VEC_FREE(o->svcs);
	VEC_FREE(o->dhcps);
	VEC_FREE(o->leases);
	VEC_FREE(o->dnss);
	VEC_FREE(o->ssdp);
	VEC_FREE(o->stp);
	VEC_FREE(o->lldp);
	VEC_FREE(o->ospf);
	VEC_FREE(o->rip);
	VEC_FREE(o->vrrp);
	VEC_FREE(o->ra);
	VEC_FREE(o->vlans);
	VEC_FREE(o->fps);
	hmap_free(&o->st_idx);
	hmap_free(&o->ip4_idx);
	hmap_free(&o->ip6_idx);
	hmap_free(&o->fact_idx);
}

struct station *obs_station_find(const struct obs *o, const uint8_t mac[6])
{
	size_t *i = hmap_get(&o->st_idx, mac, 6);
	return i ? &o->st.v[*i] : NULL;
}

struct station *obs_station(struct obs *o, const uint8_t mac[6])
{
	struct station *s = obs_station_find(o, mac);
	if (s)
		return s;
	if (o->st.n >= NM_MAX_STATIONS) {
		o->dropped_facts++;
		return NULL;
	}
	hmap_put(&o->st_idx, mac, 6, o->st.n, NULL);
	VEC_PUSH_ZERO(o->st);
	s = &o->st.v[o->st.n - 1];
	memcpy(s->mac, mac, 6);
	return s;
}

static void ip4key(uint8_t k[6], uint16_t vid, uint32_t ip)
{
	k[0] = (uint8_t)(vid >> 8);
	k[1] = (uint8_t)vid;
	k[2] = (uint8_t)(ip >> 24);
	k[3] = (uint8_t)(ip >> 16);
	k[4] = (uint8_t)(ip >> 8);
	k[5] = (uint8_t)ip;
}

struct ip4info *obs_ip4_find(const struct obs *o, uint16_t vid, uint32_t ip)
{
	uint8_t k[6];
	ip4key(k, vid, ip);
	size_t *i = hmap_get(&o->ip4_idx, k, 6);
	return i ? &o->ip4.v[*i] : NULL;
}

struct ip4info *obs_ip4(struct obs *o, uint16_t vid, uint32_t ip)
{
	struct ip4info *r = obs_ip4_find(o, vid, ip);
	if (r)
		return r;
	if (o->ip4.n >= NM_MAX_IP4) {
		o->dropped_facts++;
		return NULL;
	}
	uint8_t k[6];
	ip4key(k, vid, ip);
	hmap_put(&o->ip4_idx, k, 6, o->ip4.n, NULL);
	VEC_PUSH_ZERO(o->ip4);
	r = &o->ip4.v[o->ip4.n - 1];
	r->vid = vid;
	r->ip = ip;
	return r;
}

struct ip6info *obs_ip6(struct obs *o, uint16_t vid, const uint8_t ip[16])
{
	uint8_t k[18];
	k[0] = (uint8_t)(vid >> 8);
	k[1] = (uint8_t)vid;
	memcpy(k + 2, ip, 16);
	size_t *i = hmap_get(&o->ip6_idx, k, 18);
	if (i)
		return &o->ip6.v[*i];
	if (o->ip6.n >= NM_MAX_IP6) {
		o->dropped_facts++;
		return NULL;
	}
	hmap_put(&o->ip6_idx, k, 18, o->ip6.n, NULL);
	VEC_PUSH_ZERO(o->ip6);
	struct ip6info *r = &o->ip6.v[o->ip6.n - 1];
	r->vid = vid;
	memcpy(r->ip, ip, 16);
	return r;
}

void macref_add(struct macref *r, const uint8_t mac[6])
{
	int free_slot = -1, min_slot = 0;
	for (int i = 0; i < NM_MACREF; i++) {
		if (r[i].count && !memcmp(r[i].mac, mac, 6)) {
			if (r[i].count < UINT32_MAX)
				r[i].count++;
			return;
		}
		if (!r[i].count && free_slot < 0)
			free_slot = i;
		if (r[i].count < r[min_slot].count)
			min_slot = i;
	}
	/* table full: replace the least frequent entry (space-saving sketch) */
	int i = free_slot >= 0 ? free_slot : min_slot;
	uint32_t base = free_slot >= 0 ? 0 : r[i].count;
	memcpy(r[i].mac, mac, 6);
	r[i].count = base + 1;
}

const struct macref *macref_top(const struct macref *r, double *share)
{
	const struct macref *best = NULL;
	uint64_t total = 0;
	for (int i = 0; i < NM_MACREF; i++) {
		total += r[i].count;
		if (r[i].count && (!best || r[i].count > best->count))
			best = &r[i];
	}
	if (share)
		*share = best && total ? (double)best->count / (double)total : 0;
	return best;
}

size_t obs_fact_lookup(struct obs *o, const char *key, size_t n_current, int *created)
{
	uint64_t h = fnv1a64(key, strlen(key), 0x6e6d);
	uint64_t h2 = fnv1a64(key, strlen(key), 0x1234567);
	uint8_t k[16];
	memcpy(k, &h, 8);
	memcpy(k + 8, &h2, 8);
	size_t *i = hmap_get(&o->fact_idx, k, 16);
	if (i) {
		*created = 0;
		return *i;
	}
	if (n_current >= NM_MAX_FACTS) {
		o->dropped_facts++;
		*created = 0;
		return SIZE_MAX;
	}
	hmap_put(&o->fact_idx, k, 16, n_current, NULL);
	*created = 1;
	return n_current;
}
