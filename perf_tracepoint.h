/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __PERF_TRACEPOINT_H
#define __PERF_TRACEPOINT_H

struct getpid_perf_event {
    __u32 pid;
    __u32 ppid;
    char comm[16];
    __u64 ts;
};

#endif /* __PERF_TRACEPOINT_H */