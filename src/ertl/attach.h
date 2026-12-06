/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file attach.h
 * libbnclattach.so, dlopen'd by the daemon: load the agent (ERTL) into a running
 * process. Separate so frida-core is mapped only while attaching.
 */

#ifdef __cplusplus
extern "C" {
#endif

/** Entry point ERTL calls in the agent: `void (const char *data, int *stay, void *)`. */
#define BNCL_FRIDA_ENTRY "bncl_frida_entry"

/**
 * [AISLOP]: Load `so` into `pid` (ERTL), call BNCL_FRIDA_ENTRY, then read
 * BNCL_CTRL_SYM and pidfd_getfd() the daemon end. Blocks up to a few seconds.
 * @param chan out: the daemon end, in the caller's fd table
 * @param ctrl out: address of BNCL_CTRL_SYM in the target
 * @return 0 on success
 */
int
bncl_attach_agent(int pid, const char* so, int* chan, unsigned long* ctrl);

/** @return address of BNCL_CTRL_SYM in `pid` (an already ERTL-loaded `so`), or 0 */
unsigned long
bncl_ctrl_addr(int pid, const char* so);

#ifdef __cplusplus
}
#endif
