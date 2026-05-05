/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __RAW_TRACEPOINT_H
#define __RAW_TRACEPOINT_H

struct event {
    __u32 pid;
    __u32 ppid;
    char comm[16];
    long syscall_nr;
};

#endif /* __RAW_TRACEPOINT_H */