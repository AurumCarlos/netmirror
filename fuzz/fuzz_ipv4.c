/* libFuzzer target: ipv4 dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_ip4 out;
	(void)nm_ip4_parse(data, size, &out);
	return 0;
}
