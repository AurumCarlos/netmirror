#include "t.h"

#include <ctype.h>
#include <stdlib.h>

int t_failures, t_checks;
const char *t_current = "";

size_t hex(uint8_t *buf, size_t cap, const char *s)
{
	size_t n = 0;
	int hi = -1;
	for (; *s; s++) {
		int c = (unsigned char)*s;
		if (isspace(c) || c == ':' || c == '|')
			continue;
		int v = isdigit(c) ? c - '0' : (tolower(c) >= 'a' && tolower(c) <= 'f') ? tolower(c) - 'a' + 10 : -1;
		if (v < 0) {
			fprintf(stderr, "bad hex char '%c'\n", c);
			abort();
		}
		if (hi < 0) {
			hi = v;
		} else {
			if (n >= cap)
				abort();
			buf[n++] = (uint8_t)(hi << 4 | v);
			hi = -1;
		}
	}
	if (hi >= 0)
		abort();
	return n;
}

#define SUITES(X)                                                             \
	X(suite_util) X(suite_dissect_l2) X(suite_dissect_l3) X(suite_dissect_app) \
	X(suite_json) X(suite_yaml) X(suite_pcapng) X(suite_sandbox)          \
	X(suite_infer) X(suite_redact) X(suite_export)

#define DECL(s) extern const struct t_case s[];
SUITES(DECL)
#undef DECL

int main(int argc, char **argv)
{
	const char *only = argc > 1 ? argv[1] : NULL;
#define RUN(s)                                                                \
	for (const struct t_case *c = s; c->name; c++) {                      \
		if (only && !strstr(c->name, only))                           \
			continue;                                             \
		t_current = c->name;                                          \
		int before = t_failures;                                      \
		c->fn();                                                      \
		printf("%s %s\n", t_failures == before ? "ok  " : "FAIL", c->name); \
	}
	SUITES(RUN)
#undef RUN
	printf("%d checks, %d failures\n", t_checks, t_failures);
	return t_failures ? 1 : 0;
}
