// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 IPADS */

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <print>
#include <thread>

#include "bootstrap.hpp"
#include "struct_ops_conflict_a.skel.h"
#include "struct_ops_conflict_b.skel.h"

static volatile bool exiting = false;

static void sig_handler(int sig) {
    (void)sig;
    exiting = true;
}

static struct bpf_link *attach_struct_ops(const char *name,
                                          const struct bpf_map *map) {
    struct bpf_link *link = bpf_map__attach_struct_ops(map);
    long err = libbpf_get_error(link);
    if (err) {
        std::println(stderr, "{}: attach {} failed ({}): {}", name,
                     bpf_map__name(map), -err, strerror((int)-err));
        return nullptr;
    }

    std::println("Attached {} using struct_ops map {}", name,
                 bpf_map__name(map));
    return link;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    bs::set_print();
    std::signal(SIGINT, sig_handler);
    std::signal(SIGTERM, sig_handler);

    auto skel_a_result =
        bs::SkelBuilder<struct_ops_conflict_a_bpf>{}
            .open_and_load()
            .transform_error([](auto ec) {
                std::println(stderr, "Failed to open/load first object: {}",
                             ec.message());
                return ec;
            });
    if (!skel_a_result) {
        return 1;
    }
    auto skel_a = std::move(skel_a_result.value());

    auto skel_b_result =
        bs::SkelBuilder<struct_ops_conflict_b_bpf>{}
            .open_and_load()
            .transform_error([](auto ec) {
                std::println(stderr, "Failed to open/load second object: {}",
                             ec.message());
                return ec;
            });
    if (!skel_b_result) {
        return 1;
    }
    auto skel_b = std::move(skel_b_result.value());

    std::println("Loading complete. Inserting first struct_ops object...");
    auto link_a = attach_struct_ops("first", skel_a->maps.ebpf_conflict_ops_A);
    if (!link_a) {
        std::println(stderr, "Cannot continue because first attach failed");
        return 1;
    }

    std::println("Loading complete. Inserting second struct_ops object...");
    auto link_b = attach_struct_ops("second", skel_b->maps.ebpf_conflict_ops_B);
    if (!link_b) {
        std::println("Expected conflict observed: second insertion failed due "
                     "to existing registration.");
    } else {
        std::println("Second insertion unexpectedly succeeded.");
        bpf_link__destroy(link_b);
        link_b = nullptr;
    }

    std::println("Press Ctrl-C to stop and cleanup.\n");
    while (!exiting) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    std::println("Detaching first struct_ops object...");
    bpf_link__destroy(link_a);
    return 0;
}
