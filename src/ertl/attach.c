// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include "ertl/attach.h"
#include "common/proto.h"

#include <elf.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <frida-core.h>

#define CHAN_TIMEOUT_MS 3000
#define CHAN_POLL_MS 2

static pthread_once_t frida_once_s = PTHREAD_ONCE_INIT;

/** frida_init() crashes if its first call is concurrent. */
static void
init_frida(void) {
    frida_init();
}

/**
 * [AISLOP]: Reads another process's memory.
 * @param pid the target process
 * @param addr address in the target
 * @param buf out: receives the bytes
 * @param len number of bytes to read
 * @return 0 on success, -1 on failure or a short read
 */
static int
peek(int pid, unsigned long addr, void* buf, size_t len) {
    struct iovec local = {buf, len};
    struct iovec remote = {(void*)addr, len};
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) != (ssize_t)len) {
        return -1;
    }
    return 0;
}

/**
 * [AISLOP]: Looks up a symbol in an ELF file's dynamic symbol table.
 * @param img the ELF file, in memory
 * @param name the symbol
 * @return the symbol's value, or 0
 */
static unsigned long
find_sym(const char* img, const char* name) {
    const Elf64_Ehdr* eh = (const Elf64_Ehdr*)img;
    const Elf64_Shdr* sh = (const Elf64_Shdr*)(img + eh->e_shoff);

    for (size_t ii = 0; ii < eh->e_shnum; ii++) {
        if (sh[ii].sh_type != SHT_DYNSYM) {
            continue;
        }
        const Elf64_Sym* sym = (const Elf64_Sym*)(img + sh[ii].sh_offset);
        const char* str = img + sh[sh[ii].sh_link].sh_offset;
        size_t n = sh[ii].sh_size / sizeof(*sym);
        for (size_t kk = 0; kk < n; kk++) {
            if (strcmp(str + sym[kk].st_name, name) == 0) {
                return sym[kk].st_value;
            }
        }
    }
    return 0;
}

/**
 * [AISLOP]: Finds where a library is loaded: the memfd mapping whose first page matches it.
 * @param pid the target process
 * @param img the library, in memory
 * @return start of the mapping, or 0
 */
static unsigned long
find_base(int pid, const char* img) {
    char path[32];
    char line[1024];
    char page[4096];
    unsigned long base = 0;

    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    if (!f) {
        return 0;
    }
    while (!base && fgets(line, sizeof(line), f)) {
        unsigned long lo, off;
        if (!strstr(line, "/memfd:") || sscanf(line, "%lx-%*x %*s %lx", &lo, &off) != 2 || off) {
            continue;
        }
        if (peek(pid, lo, page, sizeof(page)) == 0 && memcmp(page, img, sizeof(page)) == 0) {
            base = lo;
        }
    }
    fclose(f);
    return base;
}

/**
 * [AISLOP]: Locates the agent's control section.
 * @param pid the target process
 * @param img the agent library, in memory
 * @return address of BNCL_CTRL_SYM in the target, or 0
 */
static unsigned long
ctrl_addr(int pid, const char* img) {
    unsigned long off = find_sym(img, BNCL_CTRL_SYM);
    if (!off) {
        return 0;
    }
    unsigned long base = find_base(pid, img);
    if (!base) {
        return 0;
    }
    return base + off;
}

/**
 * [AISLOP]: Waits for the agent to publish its control socketpair.
 * @param pid the target process
 * @param addr address of the agent's control section in the target
 * @return the daemon end, duplicated into this process, or -1
 */
static int
take_chan(int pid, unsigned long addr) {
    struct bncl_ipc_ctrl c;
    int ms = 0;

    while (peek(pid, addr, &c, sizeof(c)) != 0 || c.sock[BNCL_CTRL_SOCK_DAEMON] < 0) {
        if (ms >= CHAN_TIMEOUT_MS) {
            return -1;
        }
        usleep(CHAN_POLL_MS * 1000);
        ms += CHAN_POLL_MS;
    }
    int pidfd = syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) {
        return -1;
    }
    int fd = syscall(SYS_pidfd_getfd, pidfd, c.sock[BNCL_CTRL_SOCK_DAEMON], 0);
    close(pidfd);
    return fd;
}

unsigned long
bncl_ctrl_addr(int pid, const char* so) {
    pthread_once(&frida_once_s, init_frida);
    GMappedFile* mf = g_mapped_file_new(so, FALSE, NULL);
    if (!mf) {
        return 0;
    }
    unsigned long addr = ctrl_addr(pid, g_mapped_file_get_contents(mf));
    g_mapped_file_unref(mf);
    return addr;
}

int
bncl_attach_agent(int pid, const char* so, int* chan, unsigned long* ctrl) {
    GError* err = NULL;

    *chan = -1;
    *ctrl = 0;
    pthread_once(&frida_once_s, init_frida);
    GMappedFile* mf = g_mapped_file_new(so, FALSE, &err);
    if (!mf) {
        fprintf(stderr, "attach: %s\n", err->message);
        g_error_free(err);
        return -1;
    }
    const char* img = g_mapped_file_get_contents(mf);
    GBytes* blob = g_mapped_file_get_bytes(mf);
    g_mapped_file_unref(mf);

    FridaInjector* inj = frida_injector_new();
    frida_injector_inject_library_blob_sync(inj, pid, blob, BNCL_FRIDA_ENTRY, "", NULL, &err);
    if (err) {
        fprintf(stderr, "attach: pid %d: %s\n", pid, err->message);
        g_error_free(err);
    } else {
        // Must happen before the Frida injector is closed.
        *ctrl = ctrl_addr(pid, img);
        if (*ctrl) {
            *chan = take_chan(pid, *ctrl);
        }
        if (*chan < 0) {
            fprintf(stderr, "attach: pid %d never published a control channel\n", pid);
            *ctrl = 0;
        }
    }
    frida_injector_close_sync(inj, NULL, NULL);
    frida_unref(inj);
    g_bytes_unref(blob);
    if (*chan < 0) {
        return -1;
    }
    return 0;
}
