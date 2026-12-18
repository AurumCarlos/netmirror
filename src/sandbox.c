#include "sandbox.h"
#include "util.h"

#include <errno.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pwd.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int nm_target_user(uid_t *uid, gid_t *gid)
{
	const char *su = getenv("SUDO_UID"), *sg = getenv("SUDO_GID");
	if (getuid() == 0 && su && sg) {
		char *e1, *e2;
		errno = 0;
		unsigned long u = strtoul(su, &e1, 10), g = strtoul(sg, &e2, 10);
		if (!errno && !*e1 && !*e2 && *su && *sg && u != 0) {
			*uid = (uid_t)u;
			*gid = (gid_t)g;
			return 0;
		}
	}
	if (getuid() == 0 || geteuid() == 0) {
		struct passwd *pw = getpwnam("nobody");
		if (!pw) {
			nm_err("cannot find user 'nobody' to drop privileges to");
			return -1;
		}
		*uid = pw->pw_uid;
		*gid = pw->pw_gid;
		return 0;
	}
	*uid = getuid();
	*gid = getgid();
	return 0;
}

int nm_drop_privileges(uid_t uid, gid_t gid)
{
	if (getuid() == 0 || geteuid() == 0) {
		if (setgroups(0, NULL) != 0) {
			nm_perr("setgroups");
			return -1;
		}
		if (setresgid(gid, gid, gid) != 0) {
			nm_perr("setresgid");
			return -1;
		}
		if (setresuid(uid, uid, uid) != 0) {
			nm_perr("setresuid");
			return -1;
		}
	}
	/* Clear all capabilities (covers file capabilities via setcap). */
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];
	memset(data, 0, sizeof(data));
	if (syscall(SYS_capset, &hdr, data) != 0) {
		nm_perr("capset");
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		nm_perr("prctl(PR_SET_NO_NEW_PRIVS)");
		return -1;
	}
	/* Verify: no way back to root, no capability left. */
	if (uid != 0 && (setuid(0) == 0 || seteuid(0) == 0)) {
		nm_err("privilege drop failed: could regain root");
		return -1;
	}
	memset(data, 0, sizeof(data));
	if (syscall(SYS_capget, &hdr, data) != 0) {
		nm_perr("capget");
		return -1;
	}
	if (data[0].effective || data[0].permitted || data[1].effective || data[1].permitted) {
		nm_err("privilege drop failed: capabilities still present");
		return -1;
	}
	return 0;
}

#if defined(__x86_64__)
#define NM_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NM_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#define LD_NR BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define DENY_EPERM BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))
#define ALLOW BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define KILL BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
/* if (nr == n) skip k instructions (jump target = pc + 1 + k) */
#define JEQ(n, k) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (n), (k), 0)

int nm_seccomp_passive(int capture_fd)
{
#ifdef NM_AUDIT_ARCH
	uint32_t fd = capture_fd < 0 ? 0xffffffffu : (uint32_t)capture_fd;
	struct sock_filter f[] = {
		/* 0 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		/* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NM_AUDIT_ARCH, 1, 0),
		/* 2 */ KILL,
		/* 3 */ LD_NR,
#ifdef __x86_64__
		/* x32 ABI syscalls are not expected: kill */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1),
		KILL,
#endif
		/* transmission / new sockets -> EPERM (deny is at +N) */
		JEQ(SYS_socket, 12),
		JEQ(SYS_connect, 11),
		JEQ(SYS_sendto, 10),
		JEQ(SYS_sendmsg, 9),
		JEQ(SYS_sendmmsg, 8),
		JEQ(SYS_io_uring_setup, 7),
		/* writes: check the descriptor */
		JEQ(SYS_write, 7),
		JEQ(SYS_writev, 6),
		JEQ(SYS_pwrite64, 5),
		JEQ(SYS_pwritev, 4),
		JEQ(SYS_pwritev2, 3),
		JEQ(SYS_sendfile, 2),
		ALLOW,
		DENY_EPERM,
		/* fd check: args[0] low word */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, fd, 0, 1),
		KILL,
		ALLOW,
	};
	struct sock_fprog prog = { (unsigned short)ARRAY_LEN(f), f };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		nm_perr("prctl(PR_SET_NO_NEW_PRIVS)");
		return -1;
	}
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
		nm_perr("cannot install seccomp filter");
		return -1;
	}
	return 0;
#else
	(void)capture_fd;
	nm_warn("seccomp filter not available on this architecture");
	return 0;
#endif
}
