#pragma once
/* Stand-in for Linux's <sys/eventfd.h>. macOS has no eventfd. */
#ifndef BNCL_SHIM_SYS_EVENTFD_H
#define BNCL_SHIM_SYS_EVENTFD_H

#include <stdint.h>

#define EFD_SEMAPHORE 1
#define EFD_CLOEXEC 02000000
#define EFD_NONBLOCK 04000

typedef uint64_t eventfd_t;

#ifdef __cplusplus
extern "C" {
#endif

int eventfd(unsigned int initval, int flags);

#ifdef __cplusplus
}
#endif

#endif /* BNCL_SHIM_SYS_EVENTFD_H */
