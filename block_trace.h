// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#ifndef __BLOCK_TRACE_H
#define __BLOCK_TRACE_H

#define TASK_COMM_LEN 16
#define DISK_NAME_LEN 32

struct block_event {
    __u32 pid;
    __u32 tid;
    char comm[TASK_COMM_LEN];
    
    __u32 major;
    __u32 minor;
    char disk_name[DISK_NAME_LEN];
    
    __u64 sector;
    __u32 size;
    __u32 op_flags;
    __u64 start_time_ns;
    __u64 duration_ns;
    
    __u32 errors;
    __u32 rwbs;
};

#endif /* __BLOCK_TRACE_H */