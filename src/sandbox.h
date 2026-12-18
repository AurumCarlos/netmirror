/* Privilege drop and the passive-mode seccomp filter. */
#ifndef NM_SANDBOX_H
#define NM_SANDBOX_H

#include <sys/types.h>

/* Picks the account to drop to: SUDO_UID/SUDO_GID when started with sudo,
 * otherwise "nobody" when running as root, otherwise the current user. */
int nm_target_user(uid_t *uid, gid_t *gid);

/* setgroups/setgid/setuid (when root), then clears every capability set
 * and sets PR_SET_NO_NEW_PRIVS. Verifies the result. */
int nm_drop_privileges(uid_t uid, gid_t gid);

/* Installs the passive filter: socket(), connect(), sendto(), sendmsg(),
 * sendmmsg(), io_uring_setup() fail with EPERM; any write(), writev(),
 * pwrite64(), pwritev(), pwritev2() on capture_fd kills the process.
 * capture_fd < 0 disables the per-fd rule. */
int nm_seccomp_passive(int capture_fd);

#endif
