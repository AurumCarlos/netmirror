/* libFuzzer target: dhcp dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_dhcp out;
	(void)nm_dhcp_parse(data, size, &out);
	return 0;
}
