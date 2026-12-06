#pragma once
/*
 * Stand-in for the one thing Linux's <sys/uio.h> has that macOS does not.
 *
 * #include_next, so struct iovec and the readv/writev family still come from
 * the real header -- only process_vm_readv(2) is added, which src/attach
 * uses to read a symbol table out of another process.
 */
#include_next <sys/uio.h>

#include <sys/types.h>

ssize_t process_vm_readv(pid_t pid, const struct iovec *local, unsigned long liovcnt,
                         const struct iovec *remote, unsigned long riovcnt,
                         unsigned long flags);
