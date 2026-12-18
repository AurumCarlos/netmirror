/* Minimal pcapng writer (SHB, IDB, EPB, ISB). */
#ifndef NM_PCAPNG_W_H
#define NM_PCAPNG_W_H

#include <stdint.h>
#include <stdio.h>

struct pcapng_w {
	FILE *f;
	int err;
	uint32_t snaplen;
	uint64_t packets;
};

/* Takes ownership of fd. Writes the section and interface headers. */
int pcapng_w_open_fd(struct pcapng_w *w, int fd, int linktype, uint32_t snaplen,
		     const char *ifname, const char *comment);
int pcapng_w_packet(struct pcapng_w *w, uint64_t ts_ns, const uint8_t *data,
		    uint32_t caplen, uint32_t origlen);
int pcapng_w_stats(struct pcapng_w *w, uint64_t ts_ns, uint64_t recv, uint64_t drop);
/* Flushes and closes; returns -1 if any write failed. */
int pcapng_w_close(struct pcapng_w *w);

#endif
