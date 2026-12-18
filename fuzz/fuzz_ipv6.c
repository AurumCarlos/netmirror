/* libFuzzer target: ipv6 dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_ip6 out;
	(void)nm_ip6_parse(data, size, &out);
	return 0;
}
