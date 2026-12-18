/* libFuzzer target: vrrp dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_vrrp out;
	if (size < 1) return 0; (void)nm_vrrp_parse(data + 1, size - 1, data[0] & 1, &out);
	return 0;
}
