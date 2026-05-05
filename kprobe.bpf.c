// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2021 Sartura */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

volatile int mypid = 0;

SEC("kprobe/__x64_sys_getpid")
int BPF_KPROBE(getpid, int fd, const void *buf, size_t count) {
    // do nothing
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (pid != mypid)
        return 0;

    bpf_printk("getpid\n");
    return 0;
}

SEC("kprobe/do_unlinkat")
int BPF_KPROBE(do_unlinkat, int dfd, struct filename *name) {
    pid_t pid;
    const char *filename;

    pid = bpf_get_current_pid_tgid() >> 32;
    filename = BPF_CORE_READ(name, name);
    bpf_printk("UNLINK KPROBE: pid = %d, filename = %s\n", pid, filename);
    return 0;
}

SEC("kprobe/vfs_read")
int BPF_KPROBE(vfs_read, struct file *file, char *buf, size_t count, loff_t *pos)
{
	pid_t pid;
	const unsigned char *filename;

	pid = bpf_get_current_pid_tgid() >> 32;
	filename = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	bpf_printk("READ KPROBE: pid = %d, filename = %s, count = %zu\n", pid, filename, count);
	return 0;
}

SEC("kretprobe/do_unlinkat")
int BPF_KRETPROBE(do_unlinkat_exit, long ret)
{
	pid_t pid;

	pid = bpf_get_current_pid_tgid() >> 32;
	bpf_printk("UNLINK EXIT: pid = %d, ret = %ld\n", pid, ret);
	return 0;
}

SEC("kprobe/__x64_sys_getpid")
int BPF_KPROBE(sys_getpid)
{
	return 0;
}
