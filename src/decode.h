#ifndef NM_DECODE_H
#define NM_DECODE_H

#include <stddef.h>
#include <stdint.h>

#include "observe.h"

/* pcap link types handled by the decoder */
#define NM_LT_EN10MB 1
#define NM_LT_RAW_ALT 12
#define NM_LT_RAW 101
#define NM_LT_LINUX_SLL 113
#define NM_LT_IPV4 228
#define NM_LT_IPV6 229
#define NM_LT_LINUX_SLL2 276

/* Decodes one frame into the observation tables. Returns -1 if the link
 * type is not supported. Malformed frames are counted, not reported. */
int nm_decode(struct obs *o, int linktype, double ts, const uint8_t *data, size_t caplen,
	      size_t origlen);
int nm_linktype_supported(int linktype);

#endif
