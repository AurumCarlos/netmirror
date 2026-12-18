/* libFuzzer target: the whole pipeline. The first byte selects the link
 * type; the rest is one frame. Every input is decoded into the observation
 * tables, inferred into a model, rendered, redacted and serialised. */
#include "decode.h"
#include "infer.h"
#include "json.h"
#include "redact.h"
#include "show.h"

#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const int lts[8] = { NM_LT_EN10MB, NM_LT_EN10MB, NM_LT_LINUX_SLL, NM_LT_LINUX_SLL2,
				    NM_LT_RAW, NM_LT_IPV4, NM_LT_IPV6, NM_LT_EN10MB };
	if (size < 1)
		return 0;
	struct obs o;
	obs_init(&o);
	/* feed the frame twice with different timestamps so repetition paths run */
	nm_decode(&o, lts[data[0] & 7], 1000.0, data + 1, size - 1, size - 1);
	nm_decode(&o, lts[data[0] & 7], 1700.5, data + 1, size - 1, size - 1);
	struct json *m = nm_infer(&o, "000102030405060708090a0b0c0d0e0f");
	obs_free(&o);
	char *dot = nm_show_dot(m, 0);
	free(dot);
	FILE *devnull = fopen("/dev/null", "w");
	if (devnull) {
		nm_show_text(devnull, m, 0);
		fclose(devnull);
	}
	nm_redact(m);
	char *txt = json_dump(m, 1);
	struct json *back = json_parse(txt, __builtin_strlen(txt), NULL, 0);
	if (!back)
		__builtin_trap(); /* our own output must always parse */
	json_free(back);
	free(txt);
	json_free(m);
	return 0;
}
