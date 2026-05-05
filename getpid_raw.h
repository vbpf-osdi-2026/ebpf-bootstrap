/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __GETPID_RAW_H
#define __GETPID_RAW_H

struct getpid_event {
    __u32 pid;
    __u32 ppid;
    char comm[16];
    __u64 ts;
};

#endif /* __GETPID_RAW_H */