#include "evidence.h"

#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void evl_init(struct evl *e)
{
	e->v.v = NULL;
	e->v.n = e->v.cap = 0;
}

void evl_free(struct evl *e)
{
	for (size_t i = 0; i < e->v.n; i++)
		free(e->v.v[i].detail);
	VEC_FREE(e->v);
}

static void add(struct evl *e, const char *kind, double w, const struct seen *s, char *detail)
{
	for (size_t i = 0; i < e->v.n; i++) {
		struct ev *x = &e->v.v[i];
		if (!strcmp(x->kind, kind) && !strcmp(x->detail, detail)) {
			if (fabs(w) > fabs(x->w))
				x->w = w;
			if (s)
				seen_merge(&x->s, s);
			free(detail);
			return;
		}
	}
	struct ev n;
	memset(&n, 0, sizeof(n));
	n.kind = kind;
	n.detail = detail;
	n.w = w;
	if (s)
		n.s = *s;
	if (!n.s.count)
		n.s.count = 1;
	VEC_PUSH(e->v, n);
}

void ev_add(struct evl *e, const char *kind, double w, const struct seen *s, const char *fmt, ...)
{
	struct sb b;
	va_list ap;
	sb_init(&b);
	va_start(ap, fmt);
	sb_vprintf(&b, fmt, ap);
	va_end(ap);
	if (w > 0.99)
		w = 0.99;
	if (w < 0.01)
		w = 0.01;
	add(e, kind, w, s, sb_take(&b));
}

void ev_penalty(struct evl *e, const char *kind, double factor, const struct seen *s,
		const char *fmt, ...)
{
	struct sb b;
	va_list ap;
	sb_init(&b);
	va_start(ap, fmt);
	sb_vprintf(&b, fmt, ap);
	va_end(ap);
	if (factor < 0)
		factor = 0;
	if (factor > 1)
		factor = 1;
	add(e, kind, -(1.0 - factor), s, sb_take(&b));
}

void evl_merge(struct evl *dst, const struct evl *src)
{
	for (size_t i = 0; i < src->v.n; i++) {
		const struct ev *x = &src->v.v[i];
		add(dst, x->kind, x->w, &x->s, xstrdup(x->detail));
	}
}

double ev_eff(double w, uint32_t count)
{
	if (count < 1)
		count = 1;
	double r = 1.0 + 0.5 * log2((double)count);
	if (r > 3)
		r = 3;
	return 1.0 - pow(1.0 - w, r);
}

double evl_conf(const struct evl *e)
{
	double miss = 1.0, pen = 1.0;
	int any = 0;
	for (size_t i = 0; i < e->v.n; i++) {
		const struct ev *x = &e->v.v[i];
		if (x->w > 0) {
			miss *= 1.0 - ev_eff(x->w, x->s.count);
			any = 1;
		} else {
			pen *= 1.0 + x->w;
		}
	}
	if (!any)
		return 0;
	double c = (1.0 - miss) * pen;
	if (c > 0.99)
		c = 0.99;
	return round(c * 100.0) / 100.0;
}

int evl_has(const struct evl *e, const char *kind)
{
	for (size_t i = 0; i < e->v.n; i++)
		if (!strcmp(e->v.v[i].kind, kind))
			return 1;
	return 0;
}

void fmt_ts(char out[32], double ts)
{
	time_t t = (time_t)ts;
	struct tm tm;
	if (!gmtime_r(&t, &tm)) {
		snprintf(out, 32, "?");
		return;
	}
	int ms = (int)((ts - (double)t) * 1000.0);
	if (ms < 0)
		ms = 0;
	if (ms > 999)
		ms = 999;
	char buf[96];
	snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900,
		 tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, ms);
	snprintf(out, 32, "%.31s", buf);
}

static int ev_cmp(const void *a, const void *b)
{
	const struct ev *x = a, *y = b;
	double ex = x->w > 0 ? ev_eff(x->w, x->s.count) : 2 - x->w;
	double ey = y->w > 0 ? ev_eff(y->w, y->s.count) : 2 - y->w;
	if (ex != ey)
		return ex > ey ? -1 : 1;
	int k = strcmp(x->kind, y->kind);
	return k ? k : strcmp(x->detail, y->detail);
}

struct json *evl_json(const struct evl *e)
{
	struct json *a = json_arr();
	struct ev *tmp = xreallocarray(NULL, e->v.n ? e->v.n : 1, sizeof(*tmp));
	if (e->v.n)
		memcpy(tmp, e->v.v, e->v.n * sizeof(*tmp));
	nm_qsort(tmp, e->v.n, sizeof(*tmp), ev_cmp);
	for (size_t i = 0; i < e->v.n; i++) {
		const struct ev *x = &tmp[i];
		struct json *o = json_push(a, json_obj());
		json_set(o, "kind", json_str(x->kind));
		json_set(o, "detail", json_str(x->detail));
		json_set(o, "weight", json_num(round(x->w * 100.0) / 100.0));
		json_set(o, "count", json_num(x->s.count));
		if (x->s.first > 0) {
			char t[32];
			fmt_ts(t, x->s.first);
			json_set(o, "first_seen", json_str(t));
			fmt_ts(t, x->s.last);
			json_set(o, "last_seen", json_str(t));
		}
	}
	free(tmp);
	return a;
}
