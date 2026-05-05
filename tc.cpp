// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2022 Hengqi Chen */
/* Copyright (c) 2025 IPADS */

#include <csignal>
#include <chrono>
#include <print>
#include <thread>
#include <unistd.h>
#include <cstring>

#include "bootstrap.hpp"
#include "tc.skel.h"

#define LO_IFINDEX 1

using namespace std::chrono_literals;

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

struct TCHook {
    bpf_tc_hook hook;
    bool created = false;

    TCHook(int ifindex, bpf_tc_attach_point attach_point) {
        hook = {};
        hook.sz = sizeof(hook);
        hook.ifindex = ifindex;
        hook.attach_point = attach_point;
    }

    ~TCHook() {
        if (created) {
            bpf_tc_hook_destroy(&hook);
        }
    }

    int create() {
        int err = bpf_tc_hook_create(&hook);
        if (!err) {
            created = true;
        }
        return err;
    }
};

struct TCAttachment {
    bpf_tc_hook hook;
    bpf_tc_opts opts;
    bool attached = false;

    TCAttachment(const TCHook& tc_hook, struct bpf_program* prog)
        : hook(tc_hook.hook) {
        opts = {};
        opts.sz = sizeof(opts);
        opts.handle = 1;
        opts.priority = 1;
        opts.prog_fd = bpf_program__fd(prog);
    }

    ~TCAttachment() {
        if (attached) {
            detach();
        }
    }

    int attach() {
        int err = bpf_tc_attach(&hook, &opts);
        if (!err) {
            attached = true;
        }
        return err;
    }

    void detach() {
        if (attached) {
            opts.flags = opts.prog_fd = opts.prog_id = 0;
            bpf_tc_detach(&hook, &opts);
            attached = false;
        }
    }
};

int main(int argc, char **argv)
{
    bs::set_print();

    // Create and load BPF skeleton using framework
    auto skel_result = bs::SkelBuilder<tc_bpf>{}
        .open_and_load()
        .transform_error([](auto ec) {
            std::print(stderr, "Failed to open and load BPF skeleton: {}\n", ec.message());
            return ec;
        });

    if (!skel_result) {
        return 1;
    }

    auto skel_loaded = std::move(skel_result.value());

    // Set up TC hook with RAII management
    TCHook tc_hook(LO_IFINDEX, BPF_TC_INGRESS);

    // Create TC hook (may already exist)
    int err = tc_hook.create();
    if (err && err != -EEXIST) {
        std::print(stderr, "Failed to create TC hook: {}\n", err);
        return 1;
    }

    // Set up TC attachment with RAII management
    TCAttachment tc_attach(tc_hook, skel_loaded->progs.tc_ingress);

    err = tc_attach.attach();
    if (err) {
        std::print(stderr, "Failed to attach TC: {}\n", err);
        return 1;
    }

    // Set up signal handlers - RAII ensures cleanup on early return
    if (std::signal(SIGINT, sig_handler) == SIG_ERR) {
        std::print(stderr, "Can't set signal handler: {}\n", std::strerror(errno));
        return 1;  // TCAttachment destructor handles cleanup
    }

    std::print("Successfully started! Please run `sudo cat /sys/kernel/debug/tracing/trace_pipe` "
               "to see output of the BPF program.\n");

    // Main event loop using modern C++ features
    while (!exiting) {
        std::print(stderr, ".");
        std::this_thread::sleep_for(1s);
    }

    // RAII handles automatic cleanup when tc_attach goes out of scope
    std::print("\nClean shutdown completed.\n");

    return 0;
}
