/* json.c (strict parser, writer) and yaml.c (writer). */
#include "json.h"
#include "t.h"
#include "util.h"
#include "yaml.h"

#include <stdlib.h>

static struct json *P(const char *s)
{
	char err[128];
	return json_parse(s, strlen(s), err, sizeof(err));
}

static void t_parse_ok(void)
{
	struct json *j = P(" {\"a\": [1, -2.5e3, true, false, null], \"b\": {\"c\": \"x\\u00e9\\n\"}} ");
	CHECK(j != NULL);
	if (!j)
		return;
	struct json *a = json_get_arr(j, "a");
	CHECK_EQ(json_len(a), 5);
	CHECK(json_at(a, 1)->n == -2500);
	CHECK_EQ(json_at(a, 2)->b, 1);
	CHECK_EQ(json_at(a, 4)->t, J_NULL);
	CHECK_STR(json_get_str(json_get_obj(j, "b"), "c"), "x\xc3\xa9\n");
	json_free(j);
	j = P("\"\\ud83d\\ude00\"");
	CHECK(j && !strcmp(j->s, "\xf0\x9f\x98\x80"));
	json_free(j);
}

static void t_parse_reject(void)
{
	static const char *const bad[] = {
		"", "{", "[1,]", "{\"a\":1,}", "{\"a\":1 \"b\":2}", "{\"a\":1,\"a\":2}", "01", "1.",
		"-", "\"\\x\"", "\"\\ud800\"", "\"\\udc00x\"", "\"a\nb\"", "tru", "nul", "[1] 2",
		"\"\xc3\x28\"", "\"\xed\xa0\x80\"", "\"\xf8\x88\x80\x80\x80\"", "{1:2}", "1e999x",
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		struct json *j = P(bad[i]);
		if (j)
			fprintf(stderr, "  accepted: %s\n", bad[i]);
		CHECK(j == NULL);
		json_free(j);
	}
	/* nesting limit */
	char deep[300];
	memset(deep, '[', 200);
	memset(deep + 200, ']', 99);
	deep[299] = 0;
	CHECK(P(deep) == NULL);
}

static void t_roundtrip(void)
{
	const char *src = "{\"id\":\"host:02:00:00:00:00:01\",\"confidence\":0.93,\"n\":42,"
			  "\"big\":1e300,\"neg\":-0.001,\"s\":\"tab\\tquote\\\"ctl\\u0001\","
			  "\"arr\":[1,2,3],\"objs\":[{\"k\":null}],\"empty\":{},\"ea\":[]}";
	struct json *j = P(src);
	CHECK(j != NULL);
	if (!j)
		return;
	for (int pretty = 0; pretty < 2; pretty++) {
		char *d = json_dump(j, pretty);
		struct json *k = P(d);
		CHECK(k != NULL);
		char *d2 = k ? json_dump(k, pretty) : NULL;
		CHECK(d2 && !strcmp(d, d2));
		CHECK(strstr(d, "42") != NULL);
		CHECK(strstr(d, "\\u0001") != NULL);
		free(d);
		free(d2);
		json_free(k);
	}
	/* insertion order is kept */
	char *d = json_dump(j, 0);
	CHECK(strstr(d, "\"id\"") < strstr(d, "\"confidence\""));
	free(d);
	struct json *c = json_clone(j);
	CHECK(json_remove(c, "n") == 0);
	CHECK(json_get(c, "n") == NULL);
	CHECK(json_get(j, "n") != NULL);
	json_free(c);
	json_free(j);
}

static void t_build(void)
{
	struct json *o = json_obj();
	json_set(o, "x", json_num(1));
	json_set(o, "x", json_num(2)); /* replaces */
	CHECK_EQ(json_len(o), 1);
	CHECK(json_get_num(o, "x", 0) == 2);
	CHECK(json_get_num(o, "missing", 7) == 7);
	CHECK(json_get_str(o, "x") == NULL);
	json_set(o, "s", json_str("bad \xff utf8"));
	CHECK(utf8_valid(json_get_str(o, "s"), strlen(json_get_str(o, "s"))));
	json_free(o);
}

static void t_yaml(void)
{
	struct json *j = P("{\"name\":\"lab\",\"topology\":{\"nodes\":{\"r1\":{\"kind\":\"linux\","
			   "\"image\":\"frrouting/frr:v8.4.1\",\"binds\":[\"a:/b\",\"yes\",\"#x\",\"\"]}},"
			   "\"links\":[{\"endpoints\":[\"r1:eth1\",\"br0:r1\"]}]},\"count\":3,\"t\":true,\"z\":null}");
	CHECK(j != NULL);
	if (!j)
		return;
	char *y = yaml_dump(j);
	CHECK(strstr(y, "name: lab\n") != NULL);
	CHECK(strstr(y, "kind: linux\n") != NULL);
	CHECK(strstr(y, "\"yes\"") != NULL);  /* would be a boolean unquoted */
	CHECK(strstr(y, "\"#x\"") != NULL);   /* would be a comment */
	CHECK(strstr(y, "\"\"") != NULL);     /* empty string */
	CHECK(strstr(y, "\"a:/b\"") != NULL || strstr(y, "a:/b") != NULL);
	CHECK(strstr(y, "count: 3\n") != NULL);
	CHECK(strstr(y, "t: true\n") != NULL);
	CHECK(strstr(y, "z: null\n") != NULL);
	free(y);
	json_free(j);
	struct sb b;
	sb_init(&b);
	yaml_scalar(&b, "line1\nline2: x");
	char *s = sb_take(&b);
	CHECK(s[0] == '"' && strstr(s, "\\n") != NULL);
	free(s);
}

T_SUITE(suite_json) = {
	T(t_parse_ok), T(t_parse_reject), T(t_roundtrip), T(t_build), T_END,
};
T_SUITE(suite_yaml) = { T(t_yaml), T_END };
