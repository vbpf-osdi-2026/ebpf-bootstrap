// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "raw_tracepoint.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("raw_tracepoint/sys_enter")
int handle_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    struct pt_regs *regs;
    struct task_struct *task;
    struct event *e;
    long syscall_nr;
    
    regs = (struct pt_regs *)ctx->args[0];
    syscall_nr = ctx->args[1];
    
    // Filter for specific syscalls (write=1, read=0, openat=257)
    if (syscall_nr != 1 && syscall_nr != 0 && syscall_nr != 257)
        return 0;
    
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;
    
    task = (struct task_struct *)bpf_get_current_task();
    
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->syscall_nr = syscall_nr;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("raw_tracepoint/sched_process_exec")
int handle_exec(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)ctx->args[0];
    struct linux_binprm *bprm = (struct linux_binprm *)ctx->args[1];
    struct event *e;
    
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;
    
    e->pid = BPF_CORE_READ(task, tgid);
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->syscall_nr = -1; // Special marker for exec events
    bpf_probe_read_kernel_str(&e->comm, sizeof(e->comm), BPF_CORE_READ(task, comm));
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}