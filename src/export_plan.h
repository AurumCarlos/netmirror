/* Internal: the lab plan shared by the exporters. */
#ifndef NM_EXPORT_PLAN_H
#define NM_EXPORT_PLAN_H

#include "export.h"
#include "json.h"
#include "util.h"

#include <stdint.h>

#define PLAN_MAXIF 8
#define PLAN_MAXSVC 8
#define PLAN_MAXINET 16

enum { PN_HOST, PN_ROUTER, PN_DHCP };

struct pseg {           /* one L2 segment = one bridge */
	int vlan;           /* 0: untagged */
	char bridge[16];    /* host bridge name (<= 15 chars) */
	char label[16];
};

struct pnet {           /* one reproduced IPv4 subnet */
	char id[64];
	char cidr[20];
	uint32_t net;
	int plen;
	int seg;
	char gw_id[96];
};

struct pif {
	char name[8];       /* eth1.. */
	int seg;
	char addr[16];
	int plen;
	char mac[18];
};

struct psvc {
	int port;
	char name[48];
};

struct pvrrp {
	int vrid, prio, ifi, plen;
	char vip[16];
};

struct pnode {
	int kind;
	char name[32];
	char entity_id[96];
	const struct json *entity;
	char hostname[64];
	struct pif ifs[PLAN_MAXIF];
	int nif;
	char gw[16];
	int dhcp_client;
	struct psvc svc[PLAN_MAXSVC];
	int nsvc;
	/* routers */
	char router_id[16];
	int ospf, ospf_hello, ospf_dead;
	char ospf_area[16];
	int rip, rip_version;
	char remote[PLAN_MAXIF][20];
	int nremote;
	struct pvrrp vrrp[4];
	int nvrrp;
	char wan_if[8];
	/* dnsmasq */
	int dhcp_net, dns;
	const struct json *dhcp_cfg;
};

struct plan {
	const struct json *model;
	double minc;
	char lab[41];
	int redacted;
	VEC(struct pseg) segs;
	VEC(struct pnet) nets;
	VEC(struct pnode) nodes;
	VEC(uint32_t) used;
	VEC(char *) limits;
	size_t ndhcp;
	int uplink;         /* 1 + index of the node holding the Internet uplink, 0: none */
	char inet[PLAN_MAXINET][16];
	int ninet;
	int remote_hosts, remote_subnets;
};

int plan_build(struct plan *p, const struct json *m, const struct export_opts *o);
void plan_free(struct plan *p);
void plan_limit(struct plan *p, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

void plan_start_script(const struct plan *p, const struct pnode *nd, struct sb *b);
void plan_udhcpc_script(struct sb *b);
void plan_dnsmasq_conf(const struct plan *p, const struct pnode *nd, struct sb *b);
void plan_inet_script(const struct plan *p, struct sb *b);
void plan_frr_files(const struct plan *p, const struct pnode *nd, struct sb *conf, struct sb *daemons);
void plan_limitations(const struct plan *p, const char *format, struct sb *b);

#endif
