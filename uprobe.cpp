// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
/* Copyright (c) 2025 IPADS */

#include <cerrno>
#include <print>
#include <thread>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "bootstrap.hpp"
#include "uprobe.skel.h"

using namespace std::chrono_literals;

/* It's a global function to make sure compiler doesn't inline it. To be extra
 * sure we also use "asm volatile" and noinline attributes to prevent
 * compiler from local inlining.
 */
__attribute__((noinline)) int uprobed_add(int a, int b) {
    asm volatile("");
    return a + b;
}

__attribute__((noinline)) int uprobed_sub(int a, int b) {
    asm volatile("");
    return a - b;
}

int main(int argc, char **argv) {
    /* Set up libbpf errors and debug info callback */
    bs::set_print();

    /* Load and verify BPF application */
    auto loaded_result = bs::SkelBuilder<uprobe_bpf>{}
        .open_and_load()
        .transform_error(bs::detail::log_bpf_error());

    if (!loaded_result) {
        std::println(stderr, "Failed to open and load BPF skeleton");
        return 1;
    }

    auto loaded = std::move(loaded_result.value());

    /* Attach uprobe manually for uprobed_add function */
    LIBBPF_OPTS(bpf_uprobe_opts, uprobe_opts);

    uprobe_opts.func_name = "uprobed_add";
    uprobe_opts.retprobe = false;
    /* uprobe/uretprobe expects relative offset of the function to attach
     * to. libbpf will automatically find the offset for us if we provide the
     * function name. If the function name is not specified, libbpf will try
     * to use the function offset instead.
     */
    loaded->links.uprobe_add = bpf_program__attach_uprobe_opts(
        loaded->progs.uprobe_add,
        0 /* self pid */, "/proc/self/exe",
        0 /* offset for function */,
        &uprobe_opts /* opts */);
    if (!loaded->links.uprobe_add) {
        int err = -errno;
        std::println(stderr, "Failed to attach uprobe: {}", err);
        return 1;
    }

    /* we can also attach uprobe/uretprobe to any existing or future
     * processes that use the same binary executable; to do that we need
     * to specify -1 as PID, as we do here
     */
    uprobe_opts.func_name = "uprobed_add";
    uprobe_opts.retprobe = true;
    loaded->links.uretprobe_add = bpf_program__attach_uprobe_opts(
        loaded->progs.uretprobe_add, -1 /* self pid */, "/proc/self/exe",
        0 /* offset for function */, &uprobe_opts /* opts */);
    if (!loaded->links.uretprobe_add) {
        int err = -errno;
        std::println(stderr, "Failed to attach uprobe: {}", err);
        return 1;
    }

    /* Let libbpf perform auto-attach for uprobe_sub/uretprobe_sub
     * NOTICE: we provide path and symbol info in SEC for BPF programs
     */
    auto attached_result = loaded.attach().transform_error(bs::detail::log_bpf_error());
    if (!attached_result) {
        std::println(stderr, "Failed to auto-attach BPF skeleton");
        return 1;
    }

    auto attached = std::move(attached_result.value());

    std::println("Successfully started! Please run `sudo cat /sys/kernel/debug/tracing/trace_pipe` "
                 "to see output of the BPF programs.");

    for (int i = 0;; i++) {
        /* trigger our BPF programs */
        std::print(stderr, ".");
        uprobed_add(i, i + 1);
        uprobed_sub(i * i, i);
        std::this_thread::sleep_for(1s);
    }

    return 0;
}
