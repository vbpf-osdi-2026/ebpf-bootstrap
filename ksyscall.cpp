// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2021 Sartura */
/* Copyright (c) 2025 IPADS */

#include <csignal>
#include <print>
#include <thread>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "bootstrap.hpp"
#include "ksyscall.skel.h"

using namespace std::chrono_literals;

static volatile bool stop = false;

static void sig_handler(int signo) {
    stop = true;
}

int main(int argc, char **argv) {
    /* Set up libbpf errors and debug info callback */
    bs::set_print();

    /* Set up signal handler */
    if (std::signal(SIGINT, sig_handler) == SIG_ERR) {
        std::println(stderr, "Failed to set signal handler");
        return 1;
    }

    /* Open, load and attach BPF application */
    auto attached_result = bs::SkelBuilder<ksyscall_bpf>{}
        .open_and_load()
        .and_then([](auto loaded) { return loaded.attach(); })
        .transform_error(bs::detail::log_bpf_error());

    if (!attached_result) {
        std::println(stderr, "Failed to open, load or attach BPF skeleton");
        return 1;
    }

    auto attached = std::move(attached_result.value());

    std::println("Successfully started! Please run `sudo cat /sys/kernel/debug/tracing/trace_pipe` "
                 "to see output of the BPF programs.");

    while (!stop) {
        std::print(stderr, ".");
        std::this_thread::sleep_for(1s);
    }

    return 0;
}
