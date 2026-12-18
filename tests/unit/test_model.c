/* Inference on decoded test frames, and redaction of the resulting model. */
#include "decode.h"
#include "export.h"
#include "infer.h"
#include "json.h"
#include "observe.h"
#include "redact.h"
#include "show.h"
#include "t.h"
#include "util.h"
#include "vectors.h"

#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define SALT "00112233445566778899aabbccddeeff"

static struct json *model_from_vectors(void)
{
	static const char *const frames[] = {
		H_ARP, H_VLAN_ARP, H_STP, H_RSTP, H_CDP, H_LLDP, H_DHCP_ACK, H_DHCP_REQ,
		H_DNS_RESP, H_DNS_PTR, H_MDNS, H_LLMNR, H_NBNS_REG, H_NBSTAT, H_SSDP, H_TCP_SYN,
		H_OSPF, H_RIP, H_VRRP2,
	};
	struct obs o;
	obs_init(&o);
	uint8_t buf[2048];
	for (int rep = 0; rep < 3; rep++)
		for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
			size_t n = hex(buf, sizeof(buf), frames[i]);
			nm_decode(&o, 1, 1700000000.0 + rep * 30 + (double)i, buf, n, n);
		}
	struct json *m = nm_infer(&o, SALT);
	obs_free(&o);
	return m;
}

static struct json *entity(const struct json *m, const char *id)
{
	struct json *e = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(e); i++)
		if (!strcmp(json_get_str(json_at(e, i), "id"), id))
			return json_at(e, i);
	return NULL;
}

static int has_role(const struct json *h, const char *role)
{
	struct json *r = json_get_arr(h, "roles");
	for (size_t i = 0; i < json_len(r); i++)
		if (!strcmp(json_get_str(json_at(r, i), "role"), role))
			return 1;
	return 0;
}

/* Every claim carries a confidence in [0, 0.99] and a non-empty list of
 * evidence, each with a kind, a human detail and a weight. */
static void check_claims(const struct json *j, const char *parent_key, int *claims)
{
	if (j->t == J_ARR) {
		for (size_t i = 0; i < json_len(j); i++)
			check_claims(json_at(j, i), parent_key, claims);
		return;
	}
	if (j->t != J_OBJ)
		return;
	struct json *c = json_get(j, "confidence");
	if (c && strcmp(parent_key, "alternatives") != 0) {
		(*claims)++;
		CHECK(c->t == J_NUM && c->n >= 0 && c->n <= 0.99);
		struct json *ev = json_get_arr(j, "evidence");
		if (!json_len(ev))
			fprintf(stderr, "  claim without evidence under \"%s\": %s\n", parent_key,
				json_get_str(j, "id") ? json_get_str(j, "id") : "?");
		CHECK(json_len(ev) > 0);
		for (size_t i = 0; i < json_len(ev); i++) {
			struct json *x = json_at(ev, i);
			CHECK(json_get_str(x, "kind") && json_get_str(x, "detail"));
			CHECK(json_get(x, "weight") != NULL);
		}
	}
	for (size_t i = 0; i < j->len; i++) {
		const char *k = j->u.members[i].key;
		if (!strcmp(k, "evidence"))
			continue;
		check_claims(j->u.members[i].val, k, claims);
	}
}

static void t_infer_vectors(void)
{
	struct json *m = model_from_vectors();
	CHECK(m != NULL);
	if (!m)
		return;
	CHECK_STR(json_get_str(m, "format"), "netmirror-model");
	CHECK(json_get_num(m, "version", 0) == 1);
	struct json *s = entity(m, "subnet:192.168.1.0/24");
	CHECK(s != NULL);
	CHECK(s && json_get_num(s, "confidence", 0) >= 0.5);
	struct json *dh = entity(m, "host:aa:bb:cc:00:00:01");
	CHECK(dh && has_role(dh, "dhcp_server"));
	CHECK(dh && has_role(dh, "gateway"));
	struct json *v = entity(m, "vlan:10");
	CHECK(v != NULL);
	int claims = 0;
	check_claims(json_get_arr(m, "entities"), "entities", &claims);
	CHECK(claims > 10);
	/* deterministic for a given salt */
	struct json *m2 = model_from_vectors();
	char *a = json_dump(m, 1), *b = json_dump(m2, 1);
	CHECK(!strcmp(a, b));
	free(a);
	free(b);
	json_free(m2);
	/* show renders without error */
	FILE *f = fopen("/dev/null", "w");
	CHECK(f && nm_show_text(f, m, 0.2) == 0);
	if (f)
		fclose(f);
	char *dot = nm_show_dot(m, 0.2);
	CHECK(dot && !strncmp(dot, "graph", 5));
	free(dot);
	json_free(m);
}

static void t_infer_empty(void)
{
	struct obs o;
	obs_init(&o);
	struct json *m = nm_infer(&o, SALT);
	CHECK(m != NULL);
	CHECK_EQ(json_len(json_get_arr(m, "entities")) <= 1, 1);
	json_free(m);
	obs_free(&o);
}

/* collect identifying strings: MACs, names, public addresses */
static void collect(const struct json *j, const char *arr, const char *key, char ***out, size_t *n)
{
	if (j->t == J_ARR) {
		for (size_t i = 0; i < json_len(j); i++)
			collect(json_at(j, i), key, key, out, n);
	} else if (j->t == J_OBJ) {
		for (size_t i = 0; i < j->len; i++)
			collect(j->u.members[i].val, arr, j->u.members[i].key, out, n);
	} else if (j->t == J_STR && key) {
		uint8_t mac[6];
		uint32_t ip;
		int keep = 0;
		/* VRRP virtual MACs (00:00:5e:00:01:VRID) are standard, not identifying */
		if (parse_mac(j->s, mac) == 0 && !mac_is_multicast(mac) &&
		    !(mac[0] == 0 && mac[1] == 0 && mac[2] == 0x5e))
			keep = 1;
		if (arr && !strcmp(arr, "names") && (!strcmp(key, "name") || !strcmp(key, "fqdn")) &&
		    strlen(j->s) > 3)
			keep = 1;
		if (parse_ip4(j->s, &ip) == 0 && !ip4_is_private(ip) && !ip4_is_special(ip))
			keep = 1;
		if (keep) {
			*out = xreallocarray(*out, *n + 1, sizeof(char *));
			(*out)[(*n)++] = xstrdup(j->s);
		}
	}
}

static void t_redact(void)
{
	struct json *m = model_from_vectors();
	char **ids = NULL;
	size_t n = 0;
	collect(m, NULL, NULL, &ids, &n);
	CHECK(n > 5);
	struct json *m2 = json_clone(m);
	CHECK_EQ(nm_redact(m), 0);
	CHECK_EQ(nm_redact(m2), 0);
	CHECK(json_get(m, "redaction_salt") == NULL);
	CHECK(json_get_bool(m, "redacted", 0) == 1);
	char *d = json_dump(m, 1), *d2 = json_dump(m2, 1);
	CHECK(!strcmp(d, d2)); /* stable */
	static const char *const generic[] = { "router", "switch", "gateway", "bridge" };
	for (size_t i = 0; i < n; i++) {
		int skip = 0;
		for (size_t g = 0; g < sizeof(generic) / sizeof(generic[0]); g++)
			if (!strcasecmp(ids[i], generic[g]))
				skip = 1;
		if (!skip && strcasestr(d, ids[i])) {
			fprintf(stderr, "  still present after redaction: %s\n", ids[i]);
			CHECK(0);
		}
		free(ids[i]);
	}
	free(ids);
	/* private addresses are kept: they reveal nothing outside the LAN */
	CHECK(strstr(d, "192.168.1.0/24") != NULL);
	/* a redacted model refuses a second redaction (no salt left) */
	fprintf(stderr, "  (an error about a missing redaction_salt is expected here)\n");
	CHECK(nm_redact(m) != 0);
	free(d);
	free(d2);
	json_free(m);
	json_free(m2);
}

static void t_siphash(void)
{
	/* reference vector from the SipHash paper (key 00..0f, input 00..0e) */
	uint8_t k[16], in[15];
	for (int i = 0; i < 16; i++)
		k[i] = (uint8_t)i;
	for (int i = 0; i < 15; i++)
		in[i] = (uint8_t)i;
	CHECK(nm_siphash(k, in, 15) == 0xa129ca6149be45e5ull);
	CHECK(nm_siphash(k, "", 0) == 0x726fdb47dd0e0e31ull);
}

static int file_has(const char *dir, const char *rel, const char *needle)
{
	char *p = path_join(dir, rel);
	size_t n;
	char *t = read_file(p, &n);
	free(p);
	int r = t && (!needle || strstr(t, needle));
	free(t);
	return r;
}

static void t_export(void)
{
	struct json *m = model_from_vectors();
	char dir[] = "/tmp/nm-export-XXXXXX";
	CHECK(mkdtemp(dir) != NULL);
	struct export_opts o = { .dir = dir, .name = "unit", .min_conf = 0.5 };
	CHECK_EQ(nm_export_clab(m, &o), 0);
	CHECK(file_has(dir, "topology.clab.yml", "name: unit\n"));
	CHECK(file_has(dir, "topology.clab.yml", "kind: bridge"));
	CHECK(file_has(dir, "LIMITATIONS.md", "# Limitations"));
	CHECK(file_has(dir, "setup-bridges.sh", "type bridge"));
	CHECK_EQ(nm_export_gns3(m, &o), 0);
	CHECK(file_has(dir, "unit.gns3", "\"revision\": 9"));
	CHECK(export_name_ok("lab_1-a"));
	CHECK(!export_name_ok("../x"));
	CHECK(!export_name_ok(""));
	/* nothing to build: no subnet at this threshold */
	o.min_conf = 0.999;
	fprintf(stderr, "  (an error about nothing to build is expected here)\n");
	CHECK(nm_export_clab(m, &o) != 0);
	json_free(m);
	char *cmd[] = { "rm", "-rf", dir, NULL };
	pid_t pid = fork();
	if (pid == 0) {
		execvp(cmd[0], cmd);
		_exit(127);
	}
	int st;
	waitpid(pid, &st, 0);
}

T_SUITE(suite_export) = { T(t_export), T_END };
T_SUITE(suite_infer) = { T(t_infer_vectors), T(t_infer_empty), T_END };
T_SUITE(suite_redact) = { T(t_redact), T(t_siphash), T_END };
