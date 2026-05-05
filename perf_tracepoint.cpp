// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#include <print>
#include <signal.h>
#include <unistd.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>

#include "bootstrap.hpp"
#include "perf_tracepoint.h"
#include "perf_tracepoint.skel.h"

static volatile bool exiting = false;

static void sig_handler(int sig)
{
    exiting = true;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct getpid_perf_event *e = (const struct getpid_perf_event *)data;

    std::println("GETPID: pid={} ppid={} comm={} ts={}",
                 e->pid, e->ppid, e->comm, e->ts);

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
    bs::SkelBuilder<perf_tracepoint_bpf> builder;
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

    std::println("perf_tracepoint BPF program loaded and attached!");
    std::println("Monitoring getpid() syscall events...");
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