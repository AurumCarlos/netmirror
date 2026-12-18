/* Live capture. Strictly passive: the handle is only ever read. After it is
 * activated the process drops to an unprivileged user, clears its
 * capabilities and installs a seccomp filter that forbids transmission. */
#include "capture.h"
#include "pcapng_w.h"
#include "sandbox.h"
#include "util.h"

#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <pcap/pcap.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop_flag;

static void on_signal(int sig)
{
	(void)sig;
	stop_flag = 1;
}

static double now_mono(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static uint64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_REALTIME, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

struct cap_state {
	struct pcapng_w *w;
	int err;
};

static void on_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
	struct cap_state *cs = (struct cap_state *)user;
	if (cs->err)
		return;
	uint64_t ts = (uint64_t)h->ts.tv_sec * 1000000000ull + (uint64_t)h->ts.tv_usec;
	if (pcapng_w_packet(cs->w, ts, data, h->caplen, h->len) != 0)
		cs->err = 1;
}

int nm_capture(const struct capture_opts *o)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	errbuf[0] = 0;
	pcap_t *p = pcap_create(o->iface, errbuf);
	if (!p) {
		nm_err("cannot open %s: %s", o->iface, errbuf);
		return -1;
	}
	int snaplen = o->snaplen > 0 ? o->snaplen : 262144;
	if (pcap_set_snaplen(p, snaplen) || pcap_set_promisc(p, o->promisc) ||
	    pcap_set_timeout(p, 200) || pcap_set_buffer_size(p, 8 << 20) ||
	    pcap_set_tstamp_precision(p, PCAP_TSTAMP_PRECISION_NANO)) {
		nm_err("cannot configure capture on %s: %s", o->iface, pcap_geterr(p));
		pcap_close(p);
		return -1;
	}
	int rc = pcap_activate(p);
	if (rc < 0) {
		nm_err("cannot capture on %s: %s", o->iface, pcap_geterr(p));
		if (rc == PCAP_ERROR_PERM_DENIED)
			nm_err("capturing needs CAP_NET_RAW: run with sudo, or "
			       "sudo setcap cap_net_raw,cap_net_admin+ep $(command -v netmirror)");
		pcap_close(p);
		return -1;
	}
	if (rc > 0)
		nm_warn("%s: %s", o->iface, pcap_geterr(p));
	if (pcap_setdirection(p, PCAP_D_INOUT) != 0)
		nm_warn("cannot capture both directions: %s", pcap_geterr(p));
	if (o->filter) {
		struct bpf_program prog;
		if (pcap_compile(p, &prog, o->filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
			nm_err("bad filter '%s': %s", o->filter, pcap_geterr(p));
			pcap_close(p);
			return -1;
		}
		rc = pcap_setfilter(p, &prog);
		pcap_freecode(&prog);
		if (rc != 0) {
			nm_err("cannot set filter: %s", pcap_geterr(p));
			pcap_close(p);
			return -1;
		}
	}
	int capfd = pcap_get_selectable_fd(p);
	if (capfd < 0 || pcap_setnonblock(p, 1, errbuf) != 0) {
		nm_err("cannot poll the capture on %s: %s", o->iface, capfd < 0 ? "no selectable fd" : errbuf);
		pcap_close(p);
		return -1;
	}
	int lt = pcap_datalink(p);

	/* Open the output while we may still hold privileges, give it to the
	 * target user, then drop everything. */
	uid_t uid;
	gid_t gid;
	if (nm_target_user(&uid, &gid) != 0) {
		pcap_close(p);
		return -1;
	}
	int outfd;
	if (!strcmp(o->out, "-")) {
		outfd = dup(STDOUT_FILENO);
		if (outfd < 0) {
			nm_perr("dup stdout");
			pcap_close(p);
			return -1;
		}
	} else {
		outfd = open(o->out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
		if (outfd < 0) {
			nm_perr("cannot create %s", o->out);
			pcap_close(p);
			return -1;
		}
		if (geteuid() == 0 && uid != 0 && fchown(outfd, uid, gid) != 0)
			nm_warn("cannot chown %s: %s", o->out, strerror(errno));
	}
	if (nm_drop_privileges(uid, gid) != 0 || nm_seccomp_passive(capfd) != 0) {
		nm_err("refusing to capture without a working sandbox");
		close(outfd);
		pcap_close(p);
		return -1;
	}

	struct pcapng_w w;
	char comment[256];
	snprintf(comment, sizeof(comment), "passive capture by netmirror on %s%s%s", o->iface,
		 o->filter ? ", filter: " : "", o->filter ? o->filter : "");
	if (pcapng_w_open_fd(&w, outfd, lt, (uint32_t)snaplen, o->iface, comment) != 0) {
		pcapng_w_close(&w);
		pcap_close(p);
		return -1;
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);

	if (!o->quiet) {
		fprintf(stderr, "netmirror: passive capture on %s (linktype %s)", o->iface,
			pcap_datalink_val_to_name(lt) ? pcap_datalink_val_to_name(lt) : "?");
		if (o->duration > 0)
			fprintf(stderr, " for %.0f s", o->duration);
		fprintf(stderr, ", nothing is transmitted. Ctrl-C to stop.\n");
	}
	double start = now_mono(), last_report = start;
	int is_tty = isatty(STDERR_FILENO);
	struct cap_state cs = { &w, 0 };
	int err = 0;
	while (!stop_flag && !cs.err) {
		double now = now_mono();
		if (o->duration > 0 && now - start >= o->duration)
			break;
		if (o->count && w.packets >= o->count)
			break;
		/* libpcap's own timeout may never fire on a quiet link (TPACKET_V3
		 * starts it with the first packet): wait here, then drain */
		int wait_ms = 200;
		if (o->duration > 0) {
			double left = o->duration - (now - start);
			if (left * 1000 < wait_ms)
				wait_ms = (int)(left * 1000) + 1;
		}
		struct pollfd pf = { .fd = capfd, .events = POLLIN };
		rc = poll(&pf, 1, wait_ms);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			nm_perr("poll");
			err = 1;
			break;
		}
		int left = o->count ? (int)(o->count - w.packets) : -1;
		rc = pcap_dispatch(p, left, on_packet, (u_char *)&cs);
		if (rc == PCAP_ERROR_BREAK) {
			break;
		} else if (rc < 0) {
			nm_err("capture error: %s", pcap_geterr(p));
			err = 1;
			break;
		}
		if (!o->quiet && is_tty && now_mono() - last_report >= 1.0) {
			last_report = now_mono();
			fprintf(stderr, "\r  %llu packets, %.0f s", (unsigned long long)w.packets,
				last_report - start);
		}
	}
	if (cs.err)
		err = 1;
	struct pcap_stat st;
	memset(&st, 0, sizeof(st));
	int have_stats = pcap_stats(p, &st) == 0;
	if (have_stats)
		pcapng_w_stats(&w, now_ns(), st.ps_recv, (uint64_t)st.ps_drop + st.ps_ifdrop);
	uint64_t n = w.packets;
	if (pcapng_w_close(&w) != 0)
		err = 1;
	pcap_close(p);
	if (!o->quiet) {
		if (is_tty)
			fputc('\n', stderr);
		fprintf(stderr, "netmirror: %llu packets written to %s", (unsigned long long)n,
			o->out);
		if (have_stats)
			fprintf(stderr, " (%u dropped by the kernel)", st.ps_drop);
		fputc('\n', stderr);
	}
	return err ? -1 : 0;
}
