/* pcapng writer (read back with libpcap), and the passive sandbox. */
#include "decode.h"
#include "observe.h"
#include "pcapin.h"
#include "pcapng_w.h"
#include "sandbox.h"
#include "t.h"
#include "util.h"
#include "vectors.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void t_pcapng_roundtrip(void)
{
	char path[] = "/tmp/nm-test-XXXXXX";
	int fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	struct pcapng_w w;
	CHECK_EQ(pcapng_w_open_fd(&w, fd, 1, 262144, "eth0", "unit test"), 0);
	uint8_t f1[512], f2[512];
	size_t n1 = hex(f1, sizeof(f1), H_ARP), n2 = hex(f2, sizeof(f2), H_DHCP_ACK);
	CHECK_EQ(pcapng_w_packet(&w, 1700000000123456789ull, f1, (uint32_t)n1, (uint32_t)n1), 0);
	CHECK_EQ(pcapng_w_packet(&w, 1700000001000000001ull, f2, (uint32_t)n2, 1500), 0);
	CHECK_EQ(pcapng_w_stats(&w, 1700000002000000000ull, 2, 0), 0);
	CHECK_EQ(w.packets, 2);
	CHECK_EQ(pcapng_w_close(&w), 0);

	char err[PCAP_ERRBUF_SIZE];
	pcap_t *p = pcap_open_offline_with_tstamp_precision(path, PCAP_TSTAMP_PRECISION_NANO, err);
	CHECK(p != NULL);
	if (p) {
		CHECK_EQ(pcap_datalink(p), 1);
		struct pcap_pkthdr *h;
		const u_char *d;
		CHECK_EQ(pcap_next_ex(p, &h, &d), 1);
		CHECK_EQ(h->caplen, n1);
		CHECK_EQ(h->ts.tv_sec, 1700000000);
		CHECK_EQ(h->ts.tv_usec, 123456789); /* nanoseconds with NANO precision */
		CHECK(!memcmp(d, f1, n1));
		CHECK_EQ(pcap_next_ex(p, &h, &d), 1);
		CHECK_EQ(h->caplen, n2);
		CHECK_EQ(h->len, 1500);
		CHECK_EQ(pcap_next_ex(p, &h, &d), PCAP_ERROR_BREAK);
		pcap_close(p);
	}
	struct obs o;
	obs_init(&o);
	CHECK_EQ(nm_read_capture(&o, path), 0);
	CHECK_EQ(o.frames, 2);
	obs_free(&o);
	unlink(path);
}

static void t_read_garbage(void)
{
	char path[] = "/tmp/nm-test-XXXXXX";
	int fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK_EQ(write(fd, "not a capture at all, just text\n", 32), 32);
	close(fd);
	struct obs o;
	obs_init(&o);
	fprintf(stderr, "  (an error message about a bad capture file is expected here)\n");
	CHECK(nm_read_capture(&o, path) != 0);
	obs_free(&o);
	unlink(path);
}

/* Runs fn in a child under the passive filter; returns its wait status. */
static int sandboxed(int (*fn)(int), int fd)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || nm_seccomp_passive(fd) != 0)
			_exit(99);
		_exit(fn(fd));
	}
	int st;
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return -1;
	return st;
}

static int try_socket(int fd)
{
	(void)fd;
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	return s < 0 && errno == EPERM ? 0 : 1;
}

static int try_sendto(int fd)
{
	char b = 0;
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9) };
	ssize_t r = sendto(fd, &b, 1, 0, (struct sockaddr *)&sa, sizeof(sa));
	return r < 0 && errno == EPERM ? 0 : 1;
}

static int try_write_other(int fd)
{
	(void)fd;
	int p[2];
	if (pipe(p) != 0)
		return 2;
	return write(p[1], "x", 1) == 1 ? 0 : 1;
}

static int try_write_capture(int fd)
{
	(void)!write(fd, "x", 1);
	return 0; /* must not be reached */
}

static void t_seccomp(void)
{
	int p[2];
	CHECK_EQ(pipe(p), 0);
	int st = sandboxed(try_socket, p[1]);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	st = sandboxed(try_sendto, p[1]);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	st = sandboxed(try_write_other, p[1]);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	st = sandboxed(try_write_capture, p[1]);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
	close(p[0]);
	close(p[1]);
}

static void t_drop_privileges(void)
{
	if (geteuid() != 0) {
		fprintf(stderr, "  (not root: privilege drop test skipped)\n");
		return;
	}
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		if (nm_drop_privileges(65534, 65534) != 0)
			_exit(1);
		if (getuid() != 65534 || geteuid() != 65534 || getgid() != 65534)
			_exit(2);
		if (setuid(0) == 0)
			_exit(3);
		_exit(0);
	}
	int st = 0;
	CHECK(pid > 0 && waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

T_SUITE(suite_pcapng) = { T(t_pcapng_roundtrip), T(t_read_garbage), T_END };
T_SUITE(suite_sandbox) = { T(t_seccomp), T(t_drop_privileges), T_END };
