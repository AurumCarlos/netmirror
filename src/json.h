/* Small JSON DOM with a strict reader and a deterministic pretty writer.
 *
 * Objects keep insertion order. Numbers are doubles. The reader rejects
 * trailing data, invalid UTF-8, unpaired surrogates, control characters in
 * strings, nesting deeper than JSON_MAX_DEPTH and documents over 256 MiB. */
#ifndef NM_JSON_H
#define NM_JSON_H

#include <stddef.h>
#include <stdint.h>

#define JSON_MAX_DEPTH 64

enum json_type { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

struct json;
struct json_member {
	char *key;
	struct json *val;
};

struct json {
	enum json_type t;
	int b;
	double n;
	char *s;
	size_t len; /* items or members */
	size_t cap;
	union {
		struct json **items;
		struct json_member *members;
	} u;
};

struct json *json_null(void);
struct json *json_bool(int b);
struct json *json_num(double n);
struct json *json_str(const char *s);  /* copies; invalid UTF-8 is replaced */
struct json *json_strn(const char *s, size_t n);
struct json *json_strf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
struct json *json_arr(void);
struct json *json_obj(void);
void json_free(struct json *j);
struct json *json_clone(const struct json *j);

/* Appends; takes ownership of v. Returns v. */
struct json *json_push(struct json *arr, struct json *v);
/* Sets key (replacing an existing one); takes ownership of v. Returns v. */
struct json *json_set(struct json *obj, const char *key, struct json *v);
int json_remove(struct json *obj, const char *key);

/* Accessors: NULL / default when the type does not match. */
struct json *json_get(const struct json *obj, const char *key);
const char *json_get_str(const struct json *obj, const char *key);
double json_get_num(const struct json *obj, const char *key, double def);
int json_get_bool(const struct json *obj, const char *key, int def);
struct json *json_get_arr(const struct json *obj, const char *key);
struct json *json_get_obj(const struct json *obj, const char *key);
size_t json_len(const struct json *j);
struct json *json_at(const struct json *arr, size_t i);

/* Parse; on error returns NULL and writes a message into err. */
struct json *json_parse(const char *text, size_t len, char *err, size_t errsz);
/* Serialise (pretty: 2-space indent; compact otherwise). */
char *json_dump(const struct json *j, int pretty);
/* Escapes s as a JSON string literal (with quotes) into sb. */
struct sb;
void json_escape(struct sb *b, const char *s);
/* Returns 1 if s is valid UTF-8. */
int utf8_valid(const char *s, size_t n);

#endif
