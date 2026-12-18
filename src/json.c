#include "json.h"
#include "util.h"

#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static struct json *jnew(enum json_type t)
{
	struct json *j = xcalloc(1, sizeof(*j));
	j->t = t;
	return j;
}

struct json *json_null(void) { return jnew(J_NULL); }

struct json *json_bool(int b)
{
	struct json *j = jnew(J_BOOL);
	j->b = !!b;
	return j;
}

struct json *json_num(double n)
{
	struct json *j = jnew(J_NUM);
	j->n = isfinite(n) ? n : 0;
	return j;
}

/* Length of the valid UTF-8 sequence at s (n bytes left), 0 if invalid. */
static size_t utf8_seq(const unsigned char *s, size_t n)
{
	unsigned char c = s[0];
	size_t l;
	uint32_t cp;
	if (c < 0x80)
		return 1;
	if (c >= 0xc2 && c <= 0xdf) {
		l = 2;
		cp = c & 0x1f;
	} else if (c >= 0xe0 && c <= 0xef) {
		l = 3;
		cp = c & 0x0f;
	} else if (c >= 0xf0 && c <= 0xf4) {
		l = 4;
		cp = c & 0x07;
	} else {
		return 0;
	}
	if (l > n)
		return 0;
	for (size_t i = 1; i < l; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
		cp = cp << 6 | (s[i] & 0x3f);
	}
	if ((l == 3 && cp < 0x800) || (l == 4 && (cp < 0x10000 || cp > 0x10ffff)) ||
	    (cp >= 0xd800 && cp <= 0xdfff))
		return 0;
	return l;
}

int utf8_valid(const char *s, size_t n)
{
	const unsigned char *u = (const unsigned char *)s;
	for (size_t i = 0; i < n;) {
		size_t l = utf8_seq(u + i, n - i);
		if (!l)
			return 0;
		i += l;
	}
	return 1;
}

struct json *json_strn(const char *s, size_t n)
{
	struct json *j = jnew(J_STR);
	struct sb b;
	sb_init(&b);
	const unsigned char *u = (const unsigned char *)s;
	for (size_t i = 0; i < n;) {
		if (u[i] == 0)
			break;
		size_t l = utf8_seq(u + i, n - i);
		if (!l) {
			sb_putc(&b, '?');
			i++;
			continue;
		}
		sb_putn(&b, s + i, l);
		i += l;
	}
	j->len = b.len;
	j->s = sb_take(&b);
	return j;
}

struct json *json_str(const char *s)
{
	return json_strn(s ? s : "", s ? strlen(s) : 0);
}

struct json *json_strf(const char *fmt, ...)
{
	struct sb b;
	va_list ap;
	sb_init(&b);
	va_start(ap, fmt);
	sb_vprintf(&b, fmt, ap);
	va_end(ap);
	struct json *j = json_strn(sb_str(&b), b.len);
	sb_free(&b);
	return j;
}

struct json *json_arr(void) { return jnew(J_ARR); }
struct json *json_obj(void) { return jnew(J_OBJ); }

void json_free(struct json *j)
{
	if (!j)
		return;
	if (j->t == J_ARR) {
		for (size_t i = 0; i < j->len; i++)
			json_free(j->u.items[i]);
		free(j->u.items);
	} else if (j->t == J_OBJ) {
		for (size_t i = 0; i < j->len; i++) {
			free(j->u.members[i].key);
			json_free(j->u.members[i].val);
		}
		free(j->u.members);
	}
	free(j->s);
	free(j);
}

struct json *json_clone(const struct json *j)
{
	if (!j)
		return NULL;
	struct json *c = jnew(j->t);
	c->b = j->b;
	c->n = j->n;
	if (j->t == J_STR) {
		c->s = xstrndup(j->s, j->len);
		c->len = j->len;
	} else if (j->t == J_ARR) {
		for (size_t i = 0; i < j->len; i++)
			json_push(c, json_clone(j->u.items[i]));
	} else if (j->t == J_OBJ) {
		for (size_t i = 0; i < j->len; i++)
			json_set(c, j->u.members[i].key, json_clone(j->u.members[i].val));
	}
	return c;
}

struct json *json_push(struct json *arr, struct json *v)
{
	if (arr->len == arr->cap) {
		arr->cap = arr->cap ? arr->cap * 2 : 4;
		arr->u.items = xreallocarray(arr->u.items, arr->cap, sizeof(*arr->u.items));
	}
	arr->u.items[arr->len++] = v;
	return v;
}

struct json *json_set(struct json *obj, const char *key, struct json *v)
{
	for (size_t i = 0; i < obj->len; i++) {
		if (!strcmp(obj->u.members[i].key, key)) {
			json_free(obj->u.members[i].val);
			obj->u.members[i].val = v;
			return v;
		}
	}
	if (obj->len == obj->cap) {
		obj->cap = obj->cap ? obj->cap * 2 : 4;
		obj->u.members = xreallocarray(obj->u.members, obj->cap, sizeof(*obj->u.members));
	}
	obj->u.members[obj->len].key = xstrdup(key);
	obj->u.members[obj->len].val = v;
	obj->len++;
	return v;
}

int json_remove(struct json *obj, const char *key)
{
	if (!obj || obj->t != J_OBJ)
		return -1;
	for (size_t i = 0; i < obj->len; i++) {
		if (!strcmp(obj->u.members[i].key, key)) {
			free(obj->u.members[i].key);
			json_free(obj->u.members[i].val);
			memmove(&obj->u.members[i], &obj->u.members[i + 1],
				(obj->len - i - 1) * sizeof(*obj->u.members));
			obj->len--;
			return 0;
		}
	}
	return -1;
}

struct json *json_get(const struct json *obj, const char *key)
{
	if (!obj || obj->t != J_OBJ)
		return NULL;
	for (size_t i = 0; i < obj->len; i++)
		if (!strcmp(obj->u.members[i].key, key))
			return obj->u.members[i].val;
	return NULL;
}

const char *json_get_str(const struct json *obj, const char *key)
{
	struct json *v = json_get(obj, key);
	return v && v->t == J_STR ? v->s : NULL;
}

double json_get_num(const struct json *obj, const char *key, double def)
{
	struct json *v = json_get(obj, key);
	return v && v->t == J_NUM ? v->n : def;
}

int json_get_bool(const struct json *obj, const char *key, int def)
{
	struct json *v = json_get(obj, key);
	return v && v->t == J_BOOL ? v->b : def;
}

struct json *json_get_arr(const struct json *obj, const char *key)
{
	struct json *v = json_get(obj, key);
	return v && v->t == J_ARR ? v : NULL;
}

struct json *json_get_obj(const struct json *obj, const char *key)
{
	struct json *v = json_get(obj, key);
	return v && v->t == J_OBJ ? v : NULL;
}

size_t json_len(const struct json *j)
{
	return j && (j->t == J_ARR || j->t == J_OBJ) ? j->len : 0;
}

struct json *json_at(const struct json *arr, size_t i)
{
	return arr && arr->t == J_ARR && i < arr->len ? arr->u.items[i] : NULL;
}

/* ------------------------------------------------------------ reader --- */

struct parser {
	const char *s;
	size_t len, pos;
	int depth;
	char *err;
	size_t errsz;
	int failed;
};

static void perr(struct parser *p, const char *msg)
{
	if (!p->failed) {
		snprintf(p->err, p->errsz, "%s at offset %zu", msg, p->pos);
		p->failed = 1;
	}
}

static void skip_ws(struct parser *p)
{
	while (p->pos < p->len) {
		char c = p->s[p->pos];
		if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
			break;
		p->pos++;
	}
}

static int hex4(struct parser *p, uint32_t *out)
{
	if (p->len - p->pos < 4) {
		perr(p, "truncated \\u escape");
		return -1;
	}
	uint32_t v = 0;
	for (int i = 0; i < 4; i++) {
		char c = p->s[p->pos++];
		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= (uint32_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v |= (uint32_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v |= (uint32_t)(c - 'A' + 10);
		else {
			perr(p, "bad \\u escape");
			return -1;
		}
	}
	*out = v;
	return 0;
}

static void put_utf8(struct sb *b, uint32_t cp)
{
	char t[4];
	if (cp < 0x80) {
		sb_putc(b, (char)cp);
	} else if (cp < 0x800) {
		t[0] = (char)(0xc0 | cp >> 6);
		t[1] = (char)(0x80 | (cp & 0x3f));
		sb_putn(b, t, 2);
	} else if (cp < 0x10000) {
		t[0] = (char)(0xe0 | cp >> 12);
		t[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
		t[2] = (char)(0x80 | (cp & 0x3f));
		sb_putn(b, t, 3);
	} else {
		t[0] = (char)(0xf0 | cp >> 18);
		t[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
		t[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
		t[3] = (char)(0x80 | (cp & 0x3f));
		sb_putn(b, t, 4);
	}
}

static char *parse_string(struct parser *p, size_t *outlen)
{
	struct sb b;
	sb_init(&b);
	p->pos++; /* opening quote */
	for (;;) {
		if (p->pos >= p->len) {
			perr(p, "unterminated string");
			break;
		}
		unsigned char c = (unsigned char)p->s[p->pos];
		if (c == '"') {
			p->pos++;
			*outlen = b.len;
			return sb_take(&b);
		}
		if (c < 0x20) {
			perr(p, "control character in string");
			break;
		}
		if (c == '\\') {
			p->pos++;
			if (p->pos >= p->len) {
				perr(p, "truncated escape");
				break;
			}
			char e = p->s[p->pos++];
			uint32_t cp;
			switch (e) {
			case '"': sb_putc(&b, '"'); break;
			case '\\': sb_putc(&b, '\\'); break;
			case '/': sb_putc(&b, '/'); break;
			case 'b': sb_putc(&b, '\b'); break;
			case 'f': sb_putc(&b, '\f'); break;
			case 'n': sb_putc(&b, '\n'); break;
			case 'r': sb_putc(&b, '\r'); break;
			case 't': sb_putc(&b, '\t'); break;
			case 'u':
				if (hex4(p, &cp))
					goto fail;
				if (cp >= 0xd800 && cp <= 0xdbff) {
					uint32_t lo;
					if (p->len - p->pos < 2 || p->s[p->pos] != '\\' ||
					    p->s[p->pos + 1] != 'u') {
						perr(p, "unpaired surrogate");
						goto fail;
					}
					p->pos += 2;
					if (hex4(p, &lo))
						goto fail;
					if (lo < 0xdc00 || lo > 0xdfff) {
						perr(p, "unpaired surrogate");
						goto fail;
					}
					cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
				} else if (cp >= 0xdc00 && cp <= 0xdfff) {
					perr(p, "unpaired surrogate");
					goto fail;
				}
				if (cp == 0) {
					perr(p, "NUL in string");
					goto fail;
				}
				put_utf8(&b, cp);
				break;
			default:
				perr(p, "bad escape");
				goto fail;
			}
			continue;
		}
		size_t l = utf8_seq((const unsigned char *)p->s + p->pos, p->len - p->pos);
		if (!l) {
			perr(p, "invalid UTF-8");
			break;
		}
		sb_putn(&b, p->s + p->pos, l);
		p->pos += l;
	}
fail:
	sb_free(&b);
	return NULL;
}

static struct json *parse_value(struct parser *p);

static struct json *parse_number(struct parser *p)
{
	size_t st = p->pos;
	if (p->s[p->pos] == '-')
		p->pos++;
	if (p->pos >= p->len) {
		perr(p, "bad number");
		return NULL;
	}
	if (p->s[p->pos] == '0') {
		p->pos++;
	} else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
		while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
			p->pos++;
	} else {
		perr(p, "bad number");
		return NULL;
	}
	if (p->pos < p->len && p->s[p->pos] == '.') {
		p->pos++;
		size_t d = p->pos;
		while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
			p->pos++;
		if (d == p->pos) {
			perr(p, "bad number");
			return NULL;
		}
	}
	if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
		p->pos++;
		if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-'))
			p->pos++;
		size_t d = p->pos;
		while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9')
			p->pos++;
		if (d == p->pos) {
			perr(p, "bad number");
			return NULL;
		}
	}
	size_t n = p->pos - st;
	if (n > 64) {
		perr(p, "number too long");
		return NULL;
	}
	char buf[80];
	memcpy(buf, p->s + st, n);
	buf[n] = 0;
	double v = strtod(buf, NULL);
	if (!isfinite(v)) {
		perr(p, "number out of range");
		return NULL;
	}
	return json_num(v);
}

static int lit(struct parser *p, const char *w)
{
	size_t l = strlen(w);
	if (p->len - p->pos >= l && !memcmp(p->s + p->pos, w, l)) {
		p->pos += l;
		return 1;
	}
	return 0;
}

static struct json *parse_value(struct parser *p)
{
	skip_ws(p);
	if (p->pos >= p->len) {
		perr(p, "unexpected end of input");
		return NULL;
	}
	char c = p->s[p->pos];
	if (c == '{' || c == '[') {
		if (++p->depth > JSON_MAX_DEPTH) {
			perr(p, "nesting too deep");
			return NULL;
		}
		int is_obj = c == '{';
		struct json *j = is_obj ? json_obj() : json_arr();
		p->pos++;
		skip_ws(p);
		if (p->pos < p->len && p->s[p->pos] == (is_obj ? '}' : ']')) {
			p->pos++;
			p->depth--;
			return j;
		}
		for (;;) {
			skip_ws(p);
			if (is_obj) {
				if (p->pos >= p->len || p->s[p->pos] != '"') {
					perr(p, "expected key");
					goto fail;
				}
				size_t kl;
				char *key = parse_string(p, &kl);
				if (!key)
					goto fail;
				if (strlen(key) != kl || json_get(j, key)) {
					perr(p, "duplicate or invalid key");
					free(key);
					goto fail;
				}
				skip_ws(p);
				if (p->pos >= p->len || p->s[p->pos] != ':') {
					perr(p, "expected ':'");
					free(key);
					goto fail;
				}
				p->pos++;
				struct json *v = parse_value(p);
				if (!v) {
					free(key);
					goto fail;
				}
				json_set(j, key, v);
				free(key);
			} else {
				struct json *v = parse_value(p);
				if (!v)
					goto fail;
				json_push(j, v);
			}
			skip_ws(p);
			if (p->pos >= p->len) {
				perr(p, "unexpected end of input");
				goto fail;
			}
			if (p->s[p->pos] == ',') {
				p->pos++;
				continue;
			}
			if (p->s[p->pos] == (is_obj ? '}' : ']')) {
				p->pos++;
				p->depth--;
				return j;
			}
			perr(p, "expected ',' or closing bracket");
			goto fail;
		}
fail:
		json_free(j);
		return NULL;
	}
	if (c == '"') {
		size_t l;
		char *s = parse_string(p, &l);
		if (!s)
			return NULL;
		struct json *j = jnew(J_STR);
		j->s = s;
		j->len = l;
		return j;
	}
	if (c == '-' || (c >= '0' && c <= '9'))
		return parse_number(p);
	if (lit(p, "true"))
		return json_bool(1);
	if (lit(p, "false"))
		return json_bool(0);
	if (lit(p, "null"))
		return json_null();
	perr(p, "unexpected character");
	return NULL;
}

struct json *json_parse(const char *text, size_t len, char *err, size_t errsz)
{
	char dummy[8];
	struct parser p = { text, len, 0, 0, err ? err : dummy, err ? errsz : sizeof(dummy), 0 };
	if (len > ((size_t)256 << 20)) {
		snprintf(p.err, p.errsz, "document too large");
		return NULL;
	}
	if (len >= 3 && !memcmp(text, "\xef\xbb\xbf", 3))
		p.pos = 3; /* UTF-8 BOM */
	struct json *j = parse_value(&p);
	if (!j)
		return NULL;
	skip_ws(&p);
	if (p.pos != p.len) {
		perr(&p, "trailing data");
		json_free(j);
		return NULL;
	}
	return j;
}

/* ------------------------------------------------------------ writer --- */

void json_escape(struct sb *b, const char *s)
{
	sb_putc(b, '"');
	for (const unsigned char *u = (const unsigned char *)s; *u; u++) {
		switch (*u) {
		case '"': sb_puts(b, "\\\""); break;
		case '\\': sb_puts(b, "\\\\"); break;
		case '\n': sb_puts(b, "\\n"); break;
		case '\r': sb_puts(b, "\\r"); break;
		case '\t': sb_puts(b, "\\t"); break;
		default:
			if (*u < 0x20 || *u == 0x7f)
				sb_printf(b, "\\u%04x", *u);
			else
				sb_putc(b, (char)*u);
		}
	}
	sb_putc(b, '"');
}

static void fmt_num(struct sb *b, double n)
{
	if (fabs(n) < 1e15 && n == (double)(long long)n) {
		sb_printf(b, "%lld", (long long)n);
		return;
	}
	char buf[40];
	/* shortest representation that round-trips well enough for a model */
	snprintf(buf, sizeof(buf), "%.6g", n);
	if (strtod(buf, NULL) != n)
		snprintf(buf, sizeof(buf), "%.17g", n);
	sb_puts(b, buf);
}

static int is_scalar_arr(const struct json *j)
{
	for (size_t i = 0; i < j->len; i++)
		if (j->u.items[i]->t == J_ARR || j->u.items[i]->t == J_OBJ)
			return 0;
	return 1;
}

static void dump(struct sb *b, const struct json *j, int pretty, int ind)
{
	switch (j->t) {
	case J_NULL: sb_puts(b, "null"); break;
	case J_BOOL: sb_puts(b, j->b ? "true" : "false"); break;
	case J_NUM: fmt_num(b, j->n); break;
	case J_STR: json_escape(b, j->s); break;
	case J_ARR:
	case J_OBJ: {
		int obj = j->t == J_OBJ;
		if (j->len == 0) {
			sb_puts(b, obj ? "{}" : "[]");
			break;
		}
		int inl = !pretty || (!obj && is_scalar_arr(j));
		sb_putc(b, obj ? '{' : '[');
		for (size_t i = 0; i < j->len; i++) {
			if (i)
				sb_puts(b, inl && pretty ? ", " : ",");
			if (!inl)
				sb_printf(b, "\n%*s", (ind + 1) * 2, "");
			if (obj) {
				json_escape(b, j->u.members[i].key);
				sb_puts(b, pretty ? ": " : ":");
				dump(b, j->u.members[i].val, pretty, ind + 1);
			} else {
				dump(b, j->u.items[i], pretty, ind + 1);
			}
		}
		if (!inl)
			sb_printf(b, "\n%*s", ind * 2, "");
		sb_putc(b, obj ? '}' : ']');
		break;
	}
	}
}

char *json_dump(const struct json *j, int pretty)
{
	struct sb b;
	sb_init(&b);
	dump(&b, j, pretty, 0);
	if (pretty)
		sb_putc(&b, '\n');
	return sb_take(&b);
}
