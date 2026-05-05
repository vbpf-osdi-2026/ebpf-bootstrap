// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#include <bpf/libbpf.h>
#include <print>
#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>

#include "block_trace.h"
#include "block_trace.skel.h"
#include "bootstrap.hpp"

static volatile bool exiting = false;

static void sig_handler(int sig) { exiting = true; }

static const char *get_op_type(__u32 rwbs) {
    if (rwbs & (1 << 0))
        return "READ";
    if (rwbs & (1 << 1))
        return "WRITE";
    if (rwbs & (1 << 2))
        return "DISCARD";
    if (rwbs & (1 << 3))
        return "SECURE_ERASE";
    if (rwbs & (1 << 4))
        return "FLUSH";
    return "UNKNOWN";
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    const struct block_event *e = (const struct block_event *)data;

    std::println("BLOCK_IO: dev={}:{} disk={} pid={} comm={} sector={} "
                 "size={}KB op={} latency={}us errors={}",
                 e->major, e->minor, e->disk_name, e->pid, e->comm, e->sector,
                 e->size / 1024, get_op_type(e->rwbs), e->duration_ns / 1000,
                 e->errors);

    return 0;
}

int main(int argc, char **argv) {
    struct ring_buffer *rb = nullptr;
    int err;

    /* Set up libbpf errors and debug info callback */
    bs::set_print();

    /* Setup signal handler */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    /* Open and load BPF application */
    bs::SkelBuilder<block_trace_bpf> builder;
    auto attached = builder.open_and_load()
                        .and_then([](auto loaded) { return loaded.attach(); })
                        .transform_error(bs::detail::log_bpf_error())
                        .value();

    /* Set up ring buffer polling */
    rb = ring_buffer__new(bpf_map__fd(attached->maps.rb), handle_event, nullptr,
                          nullptr);
    if (!rb) {
        std::println(stderr, "Failed to create ring buffer");
        return 1;
    }

    std::println("Block I/O tracepoint BPF program loaded and attached!");
    std::println("Monitoring block:block_rq_complete events...");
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
