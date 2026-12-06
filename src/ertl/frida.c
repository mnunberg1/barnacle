// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "ertl/hook.h"

#include <dlfcn.h>
#include <stdio.h>

#include <frida-gum.h>

int
bncl_agent_channel_init(void);

static GumInterceptor* ic_s;
static int installed_s;

/**
 * [AISLOP]: Finds a function in the current process.
 * @param sym the function's name
 * @param ssl nonzero to look in libssl first
 * @return the function's address, or NULL
 */
static gpointer
resolve(const char* sym, int ssl) {
    if (ssl) {
        static const char* mods[] = {"libssl.so.3", "libssl.so", NULL};
        for (size_t ii = 0; mods[ii]; ii++) {
            GumModule* m = gum_process_find_module_by_name(mods[ii]);
            if (!m) {
                continue;
            }
            gpointer p = GSIZE_TO_POINTER(gum_module_find_export_by_name(m, sym));
            if (p) {
                return p;
            }
        }
    }
    gpointer p = GSIZE_TO_POINTER(gum_module_find_global_export_by_name(sym));
    if (p) {
        return p;
    }
    return dlsym(RTLD_DEFAULT, sym);
}

/**
 * [AISLOP]: Replaces a function with a wrapper.
 * @param sym the function's name
 * @param ssl nonzero to look in libssl first
 * @param wrapper the replacement
 * @param orig out: the original function
 */
static void
hook(const char* sym, int ssl, gpointer wrapper, gpointer* orig) {
    gpointer target = resolve(sym, ssl);
    if (!target) {
        fprintf(stderr, "agent: %s not found\n", sym);
        return;
    }
    if (gum_interceptor_replace(ic_s, target, wrapper, NULL, orig) != GUM_REPLACE_OK) {
        fprintf(stderr, "agent: cannot hook %s\n", sym);
    }
}

/**
 * Installs the wrappers. Calls after the first do nothing.
 * @param out filled with the originals
 * @return 0
 */
static int
frida_install(struct bncl_real* out) {
    if (installed_s) {
        return 0;
    }
    gum_init_embedded();
    ic_s = gum_interceptor_obtain();
    out->ssl_get_fd = (int (*)(const void*))resolve("SSL_get_fd", 1);

    gum_interceptor_begin_transaction(ic_s);
    hook("send", 0, (gpointer)bncl_send_wrapper, (gpointer*)&out->send);
    hook("recv", 0, (gpointer)bncl_recv_wrapper, (gpointer*)&out->recv);
    hook("connect", 0, (gpointer)bncl_connect_wrapper, (gpointer*)&out->connect);
    hook("close", 0, (gpointer)bncl_close_wrapper, (gpointer*)&out->close);
    if (out->ssl_get_fd) {
        hook("SSL_write", 1, (gpointer)bncl_ssl_write_wrapper, (gpointer*)&out->ssl_write);
        hook("SSL_write_ex", 1, (gpointer)bncl_ssl_write_ex_wrapper, (gpointer*)&out->ssl_write_ex);
        hook("SSL_read", 1, (gpointer)bncl_ssl_read_wrapper, (gpointer*)&out->ssl_read);
        hook("SSL_read_ex", 1, (gpointer)bncl_ssl_read_ex_wrapper, (gpointer*)&out->ssl_read_ex);
        hook("SSL_get_error", 1, (gpointer)bncl_ssl_get_error_wrapper,
             (gpointer*)&out->ssl_get_error);
    }
    gum_interceptor_end_transaction(ic_s);

    installed_s = 1;
    if (out->ssl_get_fd) {
        fprintf(stderr, "agent: hooks installed (with TLS)\n");
    } else {
        fprintf(stderr, "agent: hooks installed\n");
    }
    return 0;
}

static const struct bncl_hook_ops frida_ops = {"frida", frida_install};

/** @return the frida-gum backend */
const struct bncl_hook_ops*
bncl_hook_frida(void) {
    return &frida_ops;
}

/**
 * [AISLOP]: Called via BNCL_FRIDA_ENTRY each time the library is loaded (ERTL).
 * @param data unused
 * @param stay out: set to keep the library loaded
 * @param state unused
 */
__attribute__((visibility("default"))) void
bncl_frida_entry(G_GNUC_UNUSED const char* data, int* stay, G_GNUC_UNUSED void* state) {
    if (stay) {
        *stay = 1;
    }
    bncl_agent_channel_init();
}
