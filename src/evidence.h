/* Evidence lists and the confidence formula (docs/DESIGN.md, 3.3). */
#ifndef NM_EVIDENCE_H
#define NM_EVIDENCE_H

#include "json.h"
#include "observe.h"
#include "util.h"

struct ev {
	const char *kind; /* static string */
	char *detail;
	double w;         /* weight in (0,1]; penalties are stored as -(1 - factor) */
	struct seen s;
};

struct evl {
	VEC(struct ev) v;
};

void evl_init(struct evl *e);
void evl_free(struct evl *e);
/* Adds evidence; merges with an existing item of the same kind and detail
 * (keeps the highest weight, merges counts and timestamps). */
void ev_add(struct evl *e, const char *kind, double w, const struct seen *s, const char *fmt, ...)
	__attribute__((format(printf, 5, 6)));
/* Contradicting evidence: multiplies the final confidence by factor. */
void ev_penalty(struct evl *e, const char *kind, double factor, const struct seen *s,
		const char *fmt, ...) __attribute__((format(printf, 5, 6)));
void evl_merge(struct evl *dst, const struct evl *src);
double evl_conf(const struct evl *e);
int evl_has(const struct evl *e, const char *kind);
struct json *evl_json(const struct evl *e);

/* Effective weight of one item seen `count` times. */
double ev_eff(double w, uint32_t count);

/* ISO 8601 UTC with milliseconds. */
void fmt_ts(char out[32], double ts);

#endif
