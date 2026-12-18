/*
 * nmscore - compare a netmirror model with a topology's ground truth.
 *
 *   nmscore [--threshold T] [--confident C] [--json OUT] TRUTH.json MODEL.json
 *   nmscore --summary RESULT.json [RESULT.json ...]
 *
 * Every model claim at or above the threshold (default 0.5) is a prediction.
 * Predictions and truth are reduced to sets of keys per entity type:
 *
 *   subnet   "CIDR@VLAN"                  vlan   "VID"
 *   host     "MAC" (local, non-virtual)   address "MAC=IP"
 *   name     "MAC=shortname"              role   "HOST=role" ("=gateway@CIDR")
 *   service  "MAC=tcp/PORT" or "MAC=NAME" switch matched by bridge id, MAC or name
 *   vrrp     "VRID"                       router "ROUTER-ID" (unseen OSPF routers)
 *
 * HOST is a MAC address, or "ip:ADDR" for hosts with no MAC (remote hosts).
 * A confident error is a false positive with confidence >= C (default 0.8).
 * Remote hosts are scored on their roles only: the rest describes the far ends
 * of traffic, which the truth does not list.
 */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "util.h"

enum { T_SUBNET, T_VLAN, T_HOST, T_ADDR, T_NAME, T_ROLE, T_SVC, T_SWITCH, T_VRRP, T_ROUTER, T_N };
static const char *const tname[T_N] = { "subnet", "vlan", "host", "address", "name", "role",
					"service", "switch", "vrrp", "router" };

struct item {
	char key[160];
	double conf;
	int matched;
};
typedef VEC(struct item) itemv;

static itemv pred[T_N], truth[T_N];

static struct item *find(itemv *v, const char *k)
{
	for (size_t i = 0; i < v->n; i++)
		if (!strcmp(v->v[i].key, k))
			return &v->v[i];
	return NULL;
}

static void add(itemv *v, double conf, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void add(itemv *v, double conf, const char *fmt, ...)
{
	char k[160];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(k, sizeof(k), fmt, ap);
	va_end(ap);
	for (char *p = k; *p; p++)
		*p = (char)tolower((unsigned char)*p);
	struct item *it = find(v, k);
	if (it) {
		if (conf > it->conf)
			it->conf = conf;
		return;
	}
	VEC_PUSH_ZERO(*v);
	struct item *n = &v->v[v->n - 1];
	snprintf(n->key, sizeof(n->key), "%s", k);
	n->conf = conf;
}

static struct json *load(const char *path)
{
	size_t n;
	char *t = read_file(path, &n);
	if (!t)
		nm_die("cannot read %s", path);
	char err[256];
	struct json *j = json_parse(t, n, err, sizeof(err));
	free(t);
	if (!j)
		nm_die("%s: %s", path, err);
	return j;
}

static const char *s_or(const struct json *o, const char *k, const char *def)
{
	const char *s = json_get_str(o, k);
	return s ? s : def;
}

static void short_name(char *dst, size_t n, const char *s)
{
	snprintf(dst, n, "%s", s);
	char *d = strchr(dst, '.');
	if (d)
		*d = 0;
}

static void vlan_str(char *dst, size_t n, const struct json *o, const char *key)
{
	struct json *v = json_get(o, key);
	if (v && v->t == J_NUM)
		snprintf(dst, n, "%d", (int)v->n);
	else
		snprintf(dst, n, "-");
}

/* "subnet:192.168.1.0/24@vlan10" -> "192.168.1.0/24" */
static void subnet_cidr(char *dst, size_t n, const char *id)
{
	if (!strncmp(id, "subnet:", 7))
		id += 7;
	snprintf(dst, n, "%s", id);
	char *a = strchr(dst, '@');
	if (a)
		*a = 0;
}

/* --------------------------------------------------------------- truth --- */

struct tsw {
	char bridge_id[64], mac[18], name[128];
	int matched;
};
static VEC(struct tsw) tsw;

/* address -> MAC of a local truth host, to identify hosts known only by IP */
struct ipmac {
	char ip[46], mac[18];
};
static VEC(struct ipmac) ipmap;

static const char *mac_of_ip(const char *ip)
{
	for (size_t i = 0; i < ipmap.n; i++)
		if (!strcmp(ipmap.v[i].ip, ip))
			return ipmap.v[i].mac;
	return NULL;
}

static void svc_key(char *dst, size_t n, const struct json *s)
{
	struct json *port = json_get(s, "port");
	const char *proto = s_or(s, "proto", "tcp");
	if (port && port->t == J_NUM)
		snprintf(dst, n, "%s/%d", proto, (int)port->n);
	else
		snprintf(dst, n, "%s", s_or(s, "name", "?"));
}

static void role_key(char *dst, size_t n, const char *role, const char *subnet)
{
	if (!strcmp(role, "gateway") && subnet) {
		char c[64];
		subnet_cidr(c, sizeof(c), subnet);
		snprintf(dst, n, "gateway@%s", c);
	} else {
		snprintf(dst, n, "%s", role);
	}
}

static void load_truth(const struct json *t)
{
	char k[128], v[16];
	struct json *a = json_get_arr(t, "subnets");
	for (size_t i = 0; i < json_len(a); i++) {
		struct json *s = json_at(a, i);
		vlan_str(v, sizeof(v), s, "vlan");
		add(&truth[T_SUBNET], 1, "%s@%s", s_or(s, "cidr", "?"), v);
	}
	a = json_get_arr(t, "vlans");
	for (size_t i = 0; i < json_len(a); i++)
		add(&truth[T_VLAN], 1, "%d", (int)json_at(a, i)->n);
	a = json_get_arr(t, "hosts");
	for (size_t i = 0; i < json_len(a); i++) {
		struct json *h = json_at(a, i);
		const char *mac = json_get_str(h, "mac");
		if (!mac)
			nm_die("truth host without mac");
		struct json *ad = json_get_arr(h, "addresses");
		for (size_t k2 = 0; k2 < json_len(ad); k2++) {
			VEC_PUSH_ZERO(ipmap);
			struct ipmac *m = &ipmap.v[ipmap.n - 1];
			snprintf(m->ip, sizeof(m->ip), "%s", json_at(ad, k2)->s);
			snprintf(m->mac, sizeof(m->mac), "%s", mac);
		}
	}
	for (size_t i = 0; i < json_len(a); i++) {
		struct json *h = json_at(a, i);
		const char *mac = json_get_str(h, "mac");
		int virt = json_get_bool(h, "virtual", 0);
		if (!virt)
			add(&truth[T_HOST], 1, "%s", mac);
		struct json *ad = json_get_arr(h, "addresses");
		for (size_t k2 = 0; k2 < json_len(ad); k2++)
			add(&truth[T_ADDR], 1, "%s=%s", mac, json_at(ad, k2)->s);
		struct json *nm = json_get_arr(h, "names");
		for (size_t k2 = 0; k2 < json_len(nm); k2++) {
			short_name(k, sizeof(k), json_at(nm, k2)->s);
			add(&truth[T_NAME], 1, "%s=%s", mac, k);
		}
		struct json *rl = json_get_arr(h, "roles");
		for (size_t k2 = 0; k2 < json_len(rl); k2++) {
			struct json *r = json_at(rl, k2);
			role_key(k, sizeof(k), s_or(r, "role", "?"), json_get_str(r, "subnet"));
			add(&truth[T_ROLE], 1, "%s=%s", mac, k);
		}
		struct json *sv = json_get_arr(h, "services");
		for (size_t k2 = 0; k2 < json_len(sv); k2++) {
			svc_key(k, sizeof(k), json_at(sv, k2));
			add(&truth[T_SVC], 1, "%s=%s", mac, k);
		}
	}
	a = json_get_arr(t, "remote_hosts");
	for (size_t i = 0; i < json_len(a); i++) {
		struct json *h = json_at(a, i);
		const char *ip = s_or(h, "address", "?");
		struct json *rl = json_get_arr(h, "roles");
		for (size_t k2 = 0; k2 < json_len(rl); k2++) {
			struct json *r = json_at(rl, k2);
			role_key(k, sizeof(k), s_or(r, "role", "?"), json_get_str(r, "subnet"));
			add(&truth[T_ROLE], 1, "ip:%s=%s", ip, k);
		}
	}
	a = json_get_arr(t, "switches");
	for (size_t i = 0; i < json_len(a); i++) {
		struct json *s = json_at(a, i);
		VEC_PUSH_ZERO(tsw);
		struct tsw *w = &tsw.v[tsw.n - 1];
		snprintf(w->bridge_id, sizeof(w->bridge_id), "%s", s_or(s, "bridge_id", ""));
		snprintf(w->mac, sizeof(w->mac), "%s", s_or(s, "mac", ""));
		snprintf(w->name, sizeof(w->name), "%s", s_or(s, "name", ""));
		add(&truth[T_SWITCH], 1, "%s", w->name[0] ? w->name : w->bridge_id[0] ? w->bridge_id : w->mac);
	}
	a = json_get_arr(t, "vrrp_groups");
	for (size_t i = 0; i < json_len(a); i++)
		add(&truth[T_VRRP], 1, "%d", (int)json_get_num(json_at(a, i), "vrid", 0));
	a = json_get_arr(t, "routers");
	for (size_t i = 0; i < json_len(a); i++)
		add(&truth[T_ROUTER], 1, "%s", s_or(json_at(a, i), "router_id", "?"));
}

/* --------------------------------------------------------------- model --- */

static int ci_eq(const char *a, const char *b)
{
	return a && b && a[0] && !strcasecmp(a, b);
}

static void load_model(const struct json *m, double thr)
{
	char k[128], v[16];
	struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *e = json_at(ents, i);
		const char *type = s_or(e, "type", "");
		double cf = json_get_num(e, "confidence", 0);
		if (!strcmp(type, "subnet")) {
			if (cf < thr || strcmp(s_or(e, "family", ""), "ipv4"))
				continue;
			vlan_str(v, sizeof(v), e, "vlan");
			add(&pred[T_SUBNET], cf, "%s@%s", s_or(e, "cidr", "?"), v);
		} else if (!strcmp(type, "vlan")) {
			if (cf >= thr)
				add(&pred[T_VLAN], cf, "%d", (int)json_get_num(e, "vid", 0));
		} else if (!strcmp(type, "vrrp_group")) {
			if (cf >= thr)
				add(&pred[T_VRRP], cf, "%d", (int)json_get_num(e, "vrid", 0));
		} else if (!strcmp(type, "router")) {
			if (cf >= thr)
				add(&pred[T_ROUTER], cf, "%s", s_or(e, "router_id", "?"));
		} else if (!strcmp(type, "switch")) {
			if (cf < thr)
				continue;
			const char *bid = json_get_str(e, "bridge_id"), *mac = json_get_str(e, "mac");
			const char *name = json_get_str(e, "name");
			struct tsw *hit = NULL;
			for (size_t t = 0; t < tsw.n && !hit; t++) {
				struct tsw *w = &tsw.v[t];
				if (ci_eq(w->bridge_id, bid) || ci_eq(w->mac, mac) || ci_eq(w->name, name))
					hit = w;
			}
			if (hit) {
				/* the same device seen through two protocols counts once */
				add(&pred[T_SWITCH], cf, "%s",
				    hit->name[0] ? hit->name : hit->bridge_id[0] ? hit->bridge_id : hit->mac);
			} else {
				add(&pred[T_SWITCH], cf, "%s", s_or(e, "id", "?"));
			}
		} else if (!strcmp(type, "host")) {
			const char *mac = json_get_str(e, "mac");
			struct json *addrs = json_get_arr(e, "addresses");
			char hk[64];
			if (mac) {
				snprintf(hk, sizeof(hk), "%s", mac);
			} else {
				const char *a0 = json_len(addrs) ? json_get_str(json_at(addrs, 0), "address") : NULL;
				const char *tm = a0 ? mac_of_ip(a0) : NULL;
				if (tm)
					snprintf(hk, sizeof(hk), "%s", tm);
				else
					snprintf(hk, sizeof(hk), "ip:%s", a0 ? a0 : "?");
			}
			int local_mac = mac != NULL;
			if (local_mac && cf >= thr && !json_get_bool(e, "virtual", 0))
				add(&pred[T_HOST], cf, "%s", mac);
			if (local_mac) {
				for (size_t k2 = 0; k2 < json_len(addrs); k2++) {
					struct json *a = json_at(addrs, k2);
					double ac = json_get_num(a, "confidence", 0);
					if (ac >= thr && !strcmp(s_or(a, "family", ""), "ipv4"))
						add(&pred[T_ADDR], ac, "%s=%s", hk, s_or(a, "address", "?"));
				}
			}
			struct json *nm = json_get_arr(e, "names");
			for (size_t k2 = 0; k2 < json_len(nm); k2++) {
				struct json *n = json_at(nm, k2);
				double nc = json_get_num(n, "confidence", 0);
				if (nc < thr)
					continue;
				short_name(k, sizeof(k), s_or(n, "name", "?"));
				add(&pred[T_NAME], nc, "%s=%s", hk, k);
			}
			struct json *rl = json_get_arr(e, "roles");
			for (size_t k2 = 0; k2 < json_len(rl); k2++) {
				struct json *r = json_at(rl, k2);
				double rc = json_get_num(r, "confidence", 0);
				if (rc < thr)
					continue;
				role_key(k, sizeof(k), s_or(r, "role", "?"), json_get_str(r, "subnet"));
				add(&pred[T_ROLE], rc, "%s=%s", hk, k);
			}
			/* remote hosts are scored on their roles only */
			struct json *sv = strncmp(hk, "ip:", 3) ? json_get_arr(e, "services") : NULL;
			for (size_t k2 = 0; k2 < json_len(sv); k2++) {
				struct json *s = json_at(sv, k2);
				double sc = json_get_num(s, "confidence", 0);
				if (sc < thr)
					continue;
				svc_key(k, sizeof(k), s);
				add(&pred[T_SVC], sc, "%s=%s", hk, k);
			}
		}
	}
}

/* ------------------------------------------------------------- scoring --- */

struct score {
	int tp, fp, fn, conf_err;
};

static void score_type(int t, double confident, struct score *s, struct json *fps, struct json *fns)
{
	memset(s, 0, sizeof(*s));
	for (size_t i = 0; i < pred[t].n; i++) {
		struct item *p = &pred[t].v[i];
		struct item *h = find(&truth[t], p->key);
		if (h) {
			s->tp++;
			h->matched = 1;
		} else {
			s->fp++;
			if (p->conf >= confident)
				s->conf_err++;
			struct json *o = json_push(fps, json_obj());
			json_set(o, "type", json_str(tname[t]));
			json_set(o, "key", json_str(p->key));
			json_set(o, "confidence", json_num(p->conf));
		}
	}
	for (size_t i = 0; i < truth[t].n; i++) {
		if (truth[t].v[i].matched)
			continue;
		s->fn++;
		struct json *o = json_push(fns, json_obj());
		json_set(o, "type", json_str(tname[t]));
		json_set(o, "key", json_str(truth[t].v[i].key));
	}
}

static double ratio(int a, int b)
{
	return b ? (double)a / (double)b : 1.0;
}

static int score_main(const char *truth_path, const char *model_path, double thr, double confident,
		      const char *out)
{
	struct json *t = load(truth_path), *m = load(model_path);
	load_truth(t);
	load_model(m, thr);
	struct json *res = json_obj();
	json_set(res, "topology", json_str(s_or(t, "topology", truth_path)));
	json_set(res, "threshold", json_num(thr));
	json_set(res, "confident", json_num(confident));
	struct json *types = json_set(res, "types", json_obj());
	struct json *fps = json_arr(), *fns = json_arr();
	struct score tot = { 0, 0, 0, 0 };
	printf("%-9s %4s %4s %4s %9s %7s %5s\n", "type", "tp", "fp", "fn", "precision", "recall", "conf!");
	for (int i = 0; i < T_N; i++) {
		struct score s;
		score_type(i, confident, &s, fps, fns);
		if (!s.tp && !s.fp && !s.fn)
			continue;
		struct json *o = json_set(types, tname[i], json_obj());
		json_set(o, "tp", json_num(s.tp));
		json_set(o, "fp", json_num(s.fp));
		json_set(o, "fn", json_num(s.fn));
		json_set(o, "confident_errors", json_num(s.conf_err));
		printf("%-9s %4d %4d %4d %9.2f %7.2f %5d\n", tname[i], s.tp, s.fp, s.fn, ratio(s.tp, s.tp + s.fp),
		       ratio(s.tp, s.tp + s.fn), s.conf_err);
		tot.tp += s.tp;
		tot.fp += s.fp;
		tot.fn += s.fn;
		tot.conf_err += s.conf_err;
	}
	double p = ratio(tot.tp, tot.tp + tot.fp), r = ratio(tot.tp, tot.tp + tot.fn);
	double f1 = p + r > 0 ? 2 * p * r / (p + r) : 0;
	printf("%-9s %4d %4d %4d %9.2f %7.2f %5d   F1 %.2f\n", "TOTAL", tot.tp, tot.fp, tot.fn, p, r,
	       tot.conf_err, f1);
	for (size_t i = 0; i < json_len(fps); i++) {
		struct json *o = json_at(fps, i);
		printf("  false positive %-8s %s (%.2f)\n", json_get_str(o, "type"), json_get_str(o, "key"),
		       json_get_num(o, "confidence", 0));
	}
	for (size_t i = 0; i < json_len(fns); i++) {
		struct json *o = json_at(fns, i);
		printf("  missed         %-8s %s\n", json_get_str(o, "type"), json_get_str(o, "key"));
	}
	json_set(res, "false_positives", fps);
	json_set(res, "missed", fns);
	int rc = 0;
	if (out) {
		char *txt = json_dump(res, 1);
		size_t l = strlen(txt);
		if (write_file(out, txt, l, 0644) != 0)
			rc = 1;
		free(txt);
	}
	json_free(res);
	json_free(t);
	json_free(m);
	for (int i = 0; i < T_N; i++) {
		VEC_FREE(pred[i]);
		VEC_FREE(truth[i]);
	}
	VEC_FREE(tsw);
	VEC_FREE(ipmap);
	return rc;
}

/* ------------------------------------------------------------- summary --- */

static int summary_main(int n, char **paths)
{
	int tot[T_N][4];
	memset(tot, 0, sizeof(tot));
	int all[4] = { 0, 0, 0, 0 };
	printf("| Topology | Precision | Recall | F1 | Confident errors |\n");
	printf("|---|---:|---:|---:|---:|\n");
	for (int i = 0; i < n; i++) {
		struct json *r = load(paths[i]);
		struct json *types = json_get_obj(r, "types");
		int s[4] = { 0, 0, 0, 0 };
		for (int t = 0; t < T_N; t++) {
			struct json *o = types ? json_get_obj(types, tname[t]) : NULL;
			if (!o)
				continue;
			int v[4] = { (int)json_get_num(o, "tp", 0), (int)json_get_num(o, "fp", 0),
				     (int)json_get_num(o, "fn", 0), (int)json_get_num(o, "confident_errors", 0) };
			for (int k = 0; k < 4; k++) {
				s[k] += v[k];
				tot[t][k] += v[k];
				all[k] += v[k];
			}
		}
		double p = ratio(s[0], s[0] + s[1]), rc = ratio(s[0], s[0] + s[2]);
		printf("| %s | %.2f | %.2f | %.2f | %d |\n", s_or(r, "topology", paths[i]), p, rc,
		       p + rc > 0 ? 2 * p * rc / (p + rc) : 0, s[3]);
		json_free(r);
	}
	double p = ratio(all[0], all[0] + all[1]), rc = ratio(all[0], all[0] + all[2]);
	printf("| **All** | **%.2f** | **%.2f** | **%.2f** | **%d** |\n\n", p, rc,
	       p + rc > 0 ? 2 * p * rc / (p + rc) : 0, all[3]);
	printf("| Entity type | TP | FP | FN | Precision | Recall | Confident errors |\n");
	printf("|---|---:|---:|---:|---:|---:|---:|\n");
	for (int t = 0; t < T_N; t++) {
		if (!tot[t][0] && !tot[t][1] && !tot[t][2])
			continue;
		printf("| %s | %d | %d | %d | %.2f | %.2f | %d |\n", tname[t], tot[t][0], tot[t][1], tot[t][2],
		       ratio(tot[t][0], tot[t][0] + tot[t][1]), ratio(tot[t][0], tot[t][0] + tot[t][2]),
		       tot[t][3]);
	}
	return 0;
}

int main(int argc, char **argv)
{
	double thr = 0.5, confident = 0.8;
	const char *out = NULL;
	int i = 1;
	if (argc > 2 && !strcmp(argv[1], "--summary"))
		return summary_main(argc - 2, argv + 2);
	for (; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "--threshold") && i + 1 < argc)
			thr = atof(argv[++i]);
		else if (!strcmp(argv[i], "--confident") && i + 1 < argc)
			confident = atof(argv[++i]);
		else if (!strcmp(argv[i], "--json") && i + 1 < argc)
			out = argv[++i];
		else
			break;
	}
	if (argc - i != 2) {
		fprintf(stderr, "usage: nmscore [--threshold T] [--confident C] [--json OUT] TRUTH MODEL\n"
				"       nmscore --summary RESULT...\n");
		return 2;
	}
	return score_main(argv[i], argv[i + 1], thr, confident, out);
}
