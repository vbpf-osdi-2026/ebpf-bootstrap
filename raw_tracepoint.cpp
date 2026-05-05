// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#include <print>
#include <signal.h>
#include <unistd.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>

#include "bootstrap.hpp"
#include "raw_tracepoint.h"
#include "raw_tracepoint.skel.h"

static volatile bool exiting = false;

static void sig_handler(int sig)
{
    exiting = true;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct event *e = (const struct event *)data;
    
    if (e->syscall_nr == -1) {
        std::println("EXEC: pid={} ppid={} comm={}", e->pid, e->ppid, e->comm);
    } else {
        const char *syscall_name;
        switch (e->syscall_nr) {
            case 0: syscall_name = "read"; break;
            case 1: syscall_name = "write"; break;
            case 257: syscall_name = "openat"; break;
            default: syscall_name = "unknown"; break;
        }
        std::println("SYSCALL: pid={} ppid={} comm={} syscall={} ({})", 
                     e->pid, e->ppid, e->comm, syscall_name, e->syscall_nr);
    }
    
    return 0;
}

int main(int argc, char **argv)
{
    struct ring_buffer *rb = nullptr;
    int err;
    
    /* Set up libbpf errors and debug info callback */
    bs::set_print();
    
    /* Setup signal handler */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    
    /* Open and load BPF application */
    bs::SkelBuilder<raw_tracepoint_bpf> builder;
    auto attached = builder.open_and_load()
                        .and_then([](auto loaded) { return loaded.attach(); })
                        .transform_error(bs::detail::log_bpf_error())
                        .value();
    
    /* Set up ring buffer polling */
    rb = ring_buffer__new(bpf_map__fd(attached->maps.rb), handle_event, nullptr, nullptr);
    if (!rb) {
        std::println(stderr, "Failed to create ring buffer");
        return 1;
    }
    
    std::println("Raw tracepoint BPF program loaded and attached!");
    std::println("Monitoring sys_enter and sched_process_exec events...");
    std::println("Press Ctrl-C to exit");
    
    /* Process events */
    while (!exiting) {
        err = ring_buffer__poll(rb, 100 /* timeout, ms */);
        /* Ctrl-C will cause -EINTR */
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            std::println(stderr, "Error polling ring buffer: {}", err);
            break;
        }
    }
    
    /* Clean up */
    ring_buffer__free(rb);
    
    return err < 0 ? -err : 0;
}