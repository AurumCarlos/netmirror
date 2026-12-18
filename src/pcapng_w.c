#include "pcapng_w.h"
#include "util.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#define BT_SHB 0x0A0D0D0Au
#define BT_IDB 0x00000001u
#define BT_ISB 0x00000005u
#define BT_EPB 0x00000006u

static void put(struct pcapng_w *w, const void *p, size_t n)
{
	if (w->err || n == 0)
		return;
	if (fwrite(p, 1, n, w->f) != n)
		w->err = errno ? errno : EIO;
}

static void put32(struct pcapng_w *w, uint32_t v)
{
	put(w, &v, 4);
}

static void put16(struct pcapng_w *w, uint16_t v)
{
	put(w, &v, 2);
}

static void pad(struct pcapng_w *w, size_t n)
{
	static const uint8_t z[4];
	put(w, z, (4 - (n & 3)) & 3);
}

static size_t opt_size(size_t vlen)
{
	return 4 + ((vlen + 3) & ~(size_t)3);
}

static void put_opt(struct pcapng_w *w, uint16_t code, const void *v, size_t vlen)
{
	put16(w, code);
	put16(w, (uint16_t)vlen);
	put(w, v, vlen);
	pad(w, vlen);
}

int pcapng_w_open_fd(struct pcapng_w *w, int fd, int linktype, uint32_t snaplen,
		     const char *ifname, const char *comment)
{
	memset(w, 0, sizeof(*w));
	w->f = fdopen(fd, "wb");
	if (!w->f) {
		nm_perr("fdopen");
		close(fd);
		return -1;
	}
	w->snaplen = snaplen;

	/* Section header block */
	const char *appl = "netmirror " NM_VERSION;
	size_t clen = comment ? strlen(comment) : 0;
	if (clen > 1024)
		clen = 1024;
	uint32_t len = 28 + (uint32_t)opt_size(strlen(appl)) + 4;
	if (clen)
		len += (uint32_t)opt_size(clen);
	put32(w, BT_SHB);
	put32(w, len);
	put32(w, 0x1A2B3C4D);
	put16(w, 1);
	put16(w, 0);
	uint64_t seclen = UINT64_MAX;
	put(w, &seclen, 8);
	if (clen)
		put_opt(w, 1, comment, clen);
	put_opt(w, 4, appl, strlen(appl));
	put32(w, 0); /* opt_endofopt */
	put32(w, len);

	/* Interface description block */
	size_t nlen = ifname ? strlen(ifname) : 0;
	if (nlen > 255)
		nlen = 255;
	uint8_t tsresol = 9;
	len = 20 + (uint32_t)opt_size(1) + 4;
	if (nlen)
		len += (uint32_t)opt_size(nlen);
	put32(w, BT_IDB);
	put32(w, len);
	put16(w, (uint16_t)linktype);
	put16(w, 0);
	put32(w, snaplen);
	if (nlen)
		put_opt(w, 2, ifname, nlen);
	put_opt(w, 9, &tsresol, 1);
	put32(w, 0);
	put32(w, len);
	return w->err ? -1 : 0;
}

int pcapng_w_packet(struct pcapng_w *w, uint64_t ts_ns, const uint8_t *data,
		    uint32_t caplen, uint32_t origlen)
{
	if (caplen > w->snaplen)
		caplen = w->snaplen;
	uint32_t len = 32 + ((caplen + 3) & ~3u);
	put32(w, BT_EPB);
	put32(w, len);
	put32(w, 0);
	put32(w, (uint32_t)(ts_ns >> 32));
	put32(w, (uint32_t)ts_ns);
	put32(w, caplen);
	put32(w, origlen);
	put(w, data, caplen);
	pad(w, caplen);
	put32(w, len);
	w->packets++;
	return w->err ? -1 : 0;
}

int pcapng_w_stats(struct pcapng_w *w, uint64_t ts_ns, uint64_t recv, uint64_t drop)
{
	uint32_t len = 24 + 2 * (uint32_t)opt_size(8) + 4;
	put32(w, BT_ISB);
	put32(w, len);
	put32(w, 0);
	put32(w, (uint32_t)(ts_ns >> 32));
	put32(w, (uint32_t)ts_ns);
	put_opt(w, 4, &recv, 8);
	put_opt(w, 5, &drop, 8);
	put32(w, 0);
	put32(w, len);
	return w->err ? -1 : 0;
}

int pcapng_w_close(struct pcapng_w *w)
{
	int rc = w->err ? -1 : 0;
	if (w->err) {
		errno = w->err;
		nm_perr("write to capture file failed");
	}
	if (!w->f)
		return -1;
	if (fflush(w->f) != 0) {
		nm_perr("flush capture file");
		rc = -1;
	}
	if (fsync(fileno(w->f)) != 0 && errno != EINVAL && errno != EROFS) {
		nm_perr("fsync capture file");
		rc = -1;
	}
	if (fclose(w->f) != 0) {
		nm_perr("close capture file");
		rc = -1;
	}
	w->f = NULL;
	return rc;
}
