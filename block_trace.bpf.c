// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "block_trace.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("raw_tracepoint/block_rq_complete")
int handle_block_rq_complete(struct bpf_raw_tracepoint_args *ctx)
{
    struct block_event *e;
    struct request *rq;
    struct gendisk *disk;
    struct task_struct *task;
    u64 now = bpf_ktime_get_ns();

    rq = (struct request *)ctx->args[0];
    if (!rq)
        return 0;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    task = (struct task_struct *)bpf_get_current_task();

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    disk = BPF_CORE_READ(rq, q, disk);
    if (disk) {
        e->major = BPF_CORE_READ(disk, major);
        e->minor = BPF_CORE_READ(disk, first_minor);
        bpf_probe_read_kernel_str(&e->disk_name, sizeof(e->disk_name),
                                  BPF_CORE_READ(disk, disk_name));
    } else {
        e->major = 0;
        e->minor = 0;
        e->disk_name[0] = '\0';
    }

    e->sector = BPF_CORE_READ(rq, __sector);
    e->size = BPF_CORE_READ(rq, __data_len);
    e->op_flags = BPF_CORE_READ(rq, cmd_flags);
    e->start_time_ns = BPF_CORE_READ(rq, start_time_ns);
    e->duration_ns = now - e->start_time_ns;
    e->errors = 0;
    e->rwbs = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
