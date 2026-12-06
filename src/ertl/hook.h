/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file hook.h
 * [AISLOP]: The seam between the agent and the interception mechanism (frida-gum now,
 * bpftime possibly later). The agent implements one wrapper per hooked
 * function, with the original's signature; a backend installs them and fills
 * bncl_real_g with the originals.
 */

#include <stddef.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

ssize_t
bncl_send_wrapper(int fd, const void* buf, size_t len, int flags);
ssize_t
bncl_recv_wrapper(int fd, void* buf, size_t len, int flags);
int
bncl_connect_wrapper(int fd, const struct sockaddr* addr, socklen_t alen);
int
bncl_close_wrapper(int fd);
int
bncl_ssl_write_wrapper(void* ssl, const void* buf, int num);
int
bncl_ssl_write_ex_wrapper(void* ssl, const void* buf, size_t num, size_t* written);
int
bncl_ssl_read_wrapper(void* ssl, void* buf, int num);
int
bncl_ssl_read_ex_wrapper(void* ssl, void* buf, size_t num, size_t* readbytes);
int
bncl_ssl_get_error_wrapper(const void* ssl, int ret);

/** The originals, one per hooked function; `ssl_*` are null if there is no TLS library. */
struct bncl_real {
    ssize_t (*send)(int fd, const void* buf, size_t len, int flags);
    ssize_t (*recv)(int fd, void* buf, size_t len, int flags);
    int (*connect)(int fd, const struct sockaddr* addr, socklen_t alen);
    int (*close)(int fd);
    int (*ssl_write)(void* ssl, const void* buf, int num);
    int (*ssl_write_ex)(void* ssl, const void* buf, size_t num, size_t* written);
    int (*ssl_read)(void* ssl, void* buf, int num);
    int (*ssl_read_ex)(void* ssl, void* buf, size_t num, size_t* readbytes);
    int (*ssl_get_fd)(const void* ssl);
    int (*ssl_get_error)(const void* ssl, int ret);
};

extern struct bncl_real bncl_real_g;

struct bncl_hook_ops {
    const char* name;
    /** Install the wrappers and fill `out` with the originals. @return 0 on success */
    int (*install)(struct bncl_real* out);
};

const struct bncl_hook_ops*
bncl_hook_frida(void);

#ifdef __cplusplus
}
#endif
