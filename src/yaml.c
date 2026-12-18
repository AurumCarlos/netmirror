#include "yaml.h"
#include "util.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static int looks_special(const char *s)
{
	static const char *words[] = { "true", "false", "yes", "no", "on", "off", "y", "n",
				       "null", "~", ".inf", "-.inf", ".nan" };
	for (size_t i = 0; i < ARRAY_LEN(words); i++)
		if (!strcasecmp(s, words[i]))
			return 1;
	/* anything number-like */
	const char *p = s;
	if (*p == '-' || *p == '+')
		p++;
	if (*p == '.' || (*p >= '0' && *p <= '9')) {
		int digits = 0;
		for (; *p; p++) {
			if (*p >= '0' && *p <= '9')
				digits++;
			else if (!strchr(".eE+-_xXoOabcdefABCDEF:", *p))
				return 0;
		}
		return digits > 0;
	}
	return 0;
}

static int needs_quotes(const char *s)
{
	size_t l = strlen(s);
	if (l == 0 || looks_special(s))
		return 1;
	if (strchr("-?:,[]{}#&*!|>'\"%@`= ", s[0]))
		return 1;
	if (s[l - 1] == ' ' || s[l - 1] == ':')
		return 1;
	for (const unsigned char *u = (const unsigned char *)s; *u; u++) {
		if (*u < 0x20 || *u == 0x7f)
			return 1;
		if (*u == ':' && (u[1] == ' ' || u[1] == 0))
			return 1;
		if (*u == ' ' && u[1] == '#')
			return 1;
	}
	return 0;
}

void yaml_scalar(struct sb *b, const char *s)
{
	if (!needs_quotes(s)) {
		sb_puts(b, s);
		return;
	}
	sb_putc(b, '"');
	for (const unsigned char *u = (const unsigned char *)s; *u; u++) {
		switch (*u) {
		case '"': sb_puts(b, "\\\""); break;
		case '\\': sb_puts(b, "\\\\"); break;
		case '\n': sb_puts(b, "\\n"); break;
		case '\t': sb_puts(b, "\\t"); break;
		case '\r': sb_puts(b, "\\r"); break;
		default:
			if (*u < 0x20 || *u == 0x7f)
				sb_printf(b, "\\x%02x", *u);
			else
				sb_putc(b, (char)*u);
		}
	}
	sb_putc(b, '"');
}

static void scalar(struct sb *b, const struct json *j)
{
	switch (j->t) {
	case J_NULL: sb_puts(b, "null"); break;
	case J_BOOL: sb_puts(b, j->b ? "true" : "false"); break;
	case J_NUM:
		if (fabs(j->n) < 1e15 && j->n == (double)(long long)j->n)
			sb_printf(b, "%lld", (long long)j->n);
		else
			sb_printf(b, "%.17g", j->n);
		break;
	case J_STR: yaml_scalar(b, j->s); break;
	case J_ARR: sb_puts(b, "[]"); break;
	case J_OBJ: sb_puts(b, "{}"); break;
	}
}

static int is_coll(const struct json *j)
{
	return (j->t == J_ARR || j->t == J_OBJ) && j->len > 0;
}

static void emit(struct sb *b, const struct json *j, int ind);

static void emit_obj_members(struct sb *b, const struct json *j, int ind, int first_inline)
{
	for (size_t i = 0; i < j->len; i++) {
		const struct json_member *m = &j->u.members[i];
		if (!(i == 0 && first_inline))
			sb_printf(b, "%*s", ind * 2, "");
		yaml_scalar(b, m->key);
		sb_putc(b, ':');
		if (is_coll(m->val)) {
			sb_putc(b, '\n');
			emit(b, m->val, ind + 1);
		} else {
			sb_putc(b, ' ');
			scalar(b, m->val);
			sb_putc(b, '\n');
		}
	}
}

static void emit(struct sb *b, const struct json *j, int ind)
{
	if (!is_coll(j)) {
		sb_printf(b, "%*s", ind * 2, "");
		scalar(b, j);
		sb_putc(b, '\n');
		return;
	}
	if (j->t == J_OBJ) {
		emit_obj_members(b, j, ind, 0);
		return;
	}
	for (size_t i = 0; i < j->len; i++) {
		const struct json *it = j->u.items[i];
		sb_printf(b, "%*s- ", ind * 2, "");
		if (it->t == J_OBJ && it->len > 0) {
			emit_obj_members(b, it, ind + 1, 1);
		} else if (it->t == J_ARR && it->len > 0) {
			sb_putc(b, '\n');
			emit(b, it, ind + 1);
		} else {
			scalar(b, it);
			sb_putc(b, '\n');
		}
	}
}

char *yaml_dump(const struct json *j)
{
	struct sb b;
	sb_init(&b);
	emit(&b, j, 0);
	return sb_take(&b);
}
