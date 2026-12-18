/* Minimal unit-test harness. */
#ifndef NM_T_H
#define NM_T_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int t_failures;
extern int t_checks;
extern const char *t_current;

#define CHECK(cond)                                                           \
	do {                                                                  \
		t_checks++;                                                   \
		if (!(cond)) {                                                \
			t_failures++;                                         \
			fprintf(stderr, "  FAIL %s:%d [%s]: %s\n", __FILE__,  \
				__LINE__, t_current, #cond);                  \
		}                                                             \
	} while (0)

#define CHECK_EQ(a, b)                                                        \
	do {                                                                  \
		long long _a = (long long)(a), _b = (long long)(b);           \
		t_checks++;                                                   \
		if (_a != _b) {                                               \
			t_failures++;                                         \
			fprintf(stderr, "  FAIL %s:%d [%s]: %s == %s (%lld != %lld)\n", \
				__FILE__, __LINE__, t_current, #a, #b, _a, _b); \
		}                                                             \
	} while (0)

#define CHECK_STR(a, b)                                                       \
	do {                                                                  \
		const char *_a = (a), *_b = (b);                              \
		t_checks++;                                                   \
		if (strcmp(_a, _b) != 0) {                                    \
			t_failures++;                                         \
			fprintf(stderr, "  FAIL %s:%d [%s]: %s == \"%s\" (got \"%s\")\n", \
				__FILE__, __LINE__, t_current, #a, _b, _a);   \
		}                                                             \
	} while (0)

typedef void (*t_fn)(void);
struct t_case {
	const char *name;
	t_fn fn;
};

/* Each test file defines a table and registers it in main.c. */
#define T_SUITE(name) const struct t_case name[]
#define T(fn) { #fn, fn }
#define T_END { NULL, NULL }

/* Parses a hex string ("01 02 ab", spaces/newlines/colons ignored) into buf;
 * returns the number of bytes. Aborts on bad input. */
size_t hex(uint8_t *buf, size_t cap, const char *s);

/* Calls parse(p, n) for every prefix length n < len of a valid message and
 * checks it never crashes (ASan catches over-reads); returns the number of
 * prefixes that were (wrongly or rightly) accepted. */
#define TRUNCATION_SWEEP(buf, len, call)                                      \
	do {                                                                  \
		for (size_t _n = 0; _n < (len); _n++) {                       \
			uint8_t *_c = malloc(_n ? _n : 1);                    \
			memcpy(_c, (buf), _n);                                \
			const uint8_t *P = _c;                                \
			size_t N = _n;                                        \
			(void)P;                                              \
			(void)N;                                              \
			call;                                                 \
			free(_c);                                             \
		}                                                             \
	} while (0)

#endif
