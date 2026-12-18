/* SSDP (UPnP discovery): HTTP-like text over UDP 1900. */
#include "dissect.h"
#include "../util.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int starts_ci(const uint8_t *s, size_t n, const char *pfx)
{
	size_t l = strlen(pfx);
	return n >= l && strncasecmp((const char *)s, pfx, l) == 0;
}

static void set_field(char *dst, size_t dsz, const uint8_t *v, size_t n)
{
	while (n && (*v == ' ' || *v == '\t')) {
		v++;
		n--;
	}
	while (n && (v[n - 1] == ' ' || v[n - 1] == '\t'))
		n--;
	str_sanitize(dst, dsz, v, n);
}

int nm_ssdp_parse(const uint8_t *p, size_t len, struct nm_ssdp *out)
{
	memset(out, 0, sizeof(*out));
	size_t i = 0, lineno = 0;
	while (i < len) {
		size_t s = i;
		while (i < len && p[i] != '\n')
			i++;
		size_t e = i;
		if (i < len)
			i++; /* skip \n */
		if (e > s && p[e - 1] == '\r')
			e--;
		const uint8_t *line = p + s;
		size_t n = e - s;
		if (lineno++ == 0) {
			if (starts_ci(line, n, "NOTIFY * HTTP/1."))
				out->kind = SSDP_NOTIFY;
			else if (starts_ci(line, n, "M-SEARCH * HTTP/1."))
				out->kind = SSDP_MSEARCH;
			else if (starts_ci(line, n, "HTTP/1.1 200") || starts_ci(line, n, "HTTP/1.0 200"))
				out->kind = SSDP_RESPONSE;
			else
				return -1;
			continue;
		}
		if (n == 0)
			break; /* end of headers */
		const uint8_t *colon = memchr(line, ':', n);
		if (!colon)
			continue;
		size_t kl = (size_t)(colon - line);
		const uint8_t *v = colon + 1;
		size_t vl = n - kl - 1;
#define HDR(name, field)                                                     \
	if (kl == strlen(name) && strncasecmp((const char *)line, name, kl) == 0) { \
		set_field(out->field, sizeof(out->field), v, vl);            \
		continue;                                                    \
	}
		HDR("NT", nt)
		HDR("NTS", nts)
		HDR("ST", st)
		HDR("USN", usn)
		HDR("LOCATION", location)
		HDR("SERVER", server)
		HDR("MAN", man)
#undef HDR
		if (kl == 13 && strncasecmp((const char *)line, "CACHE-CONTROL", 13) == 0) {
			char tmp[64];
			set_field(tmp, sizeof(tmp), v, vl);
			const char *m = strstr(tmp, "max-age");
			if (m) {
				m += 7;
				while (*m == ' ' || *m == '=')
					m++;
				unsigned long a = strtoul(m, NULL, 10);
				out->max_age = a > 0xffffffffUL ? 0xffffffffu : (uint32_t)a;
			}
		}
	}
	return out->kind ? 0 : -1;
}
