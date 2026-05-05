// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2021 Sartura
 * Based on minimal.c by Facebook */

#include <CLI/CLI.hpp>
#include <algorithm>
#include <bpf/libbpf.h>
#include <errno.h>
#include <print>
#include <signal.h>
#include <string.h>
#include <string>
#include <sys/resource.h>
#include <unistd.h>
#include <vector>

#include "bootstrap.hpp"
#include "kprobe.skel.h"

static volatile sig_atomic_t stop;

static void sig_int(int signo) { stop = 1; }

// Helper: Get all program names from the skeleton
static std::vector<std::string> get_available_programs(struct bpf_object *obj) {
    std::vector<std::string> progs;
    struct bpf_program *prog = nullptr;

    while ((prog = bpf_object__next_program(obj, prog)) != nullptr) {
        const char *name = bpf_program__name(prog);
        if (name) {
            progs.emplace_back(name);
        }
    }

    return progs;
}

int main(int argc, char **argv) {
    /* Set up libbpf errors and debug info callback */
    bs::set_print();

    /* Open skeleton FIRST to discover programs */
    bs::SkelBuilder<struct kprobe_bpf> builder;
    auto opened_result = builder.open();

    if (!opened_result) {
        std::println(stderr, "Failed to open BPF skeleton: {}",
                     strerror(opened_result.error().value()));
        return 1;
    }

    auto opened = std::move(opened_result.value());

    // Discover available programs from the opened skeleton
    auto available_programs = get_available_programs(opened->obj);

    if (available_programs.empty()) {
        std::println(stderr, "Error: No programs found in BPF object");
        return 1;
    }

    // Parse command-line arguments
    CLI::App app{
        "Kprobe eBPF program loader - selectively attach kernel probes",
    };

    std::vector<std::string> programs_to_load;

    std::string available_list;
    for (size_t i = 0; i < available_programs.size(); ++i) {
        if (i > 0)
            available_list += ", ";
        available_list += available_programs[i];
    }

    app.add_option(
           "-p,--program", programs_to_load,
           std::string("Program(s) to load (can be specified multiple times)\n"
                       "Available: ") +
               available_list)
        ->expected(0, -1) // 0 or more
        ->check(CLI::IsMember(available_programs));

    CLI11_PARSE(app, argc, argv);

    // Default: load all programs if none specified
    if (programs_to_load.empty()) {
        programs_to_load = available_programs;
        std::println("No programs specified, loading all available programs");
    }

    std::print("Available programs: ");
    for (size_t i = 0; i < available_programs.size(); ++i) {
        if (i > 0)
            std::print(", ");
        std::print("{}", available_programs[i]);
    }
    std::println("");

    std::print("Loading programs: ");
    for (size_t i = 0; i < programs_to_load.size(); ++i) {
        if (i > 0)
            std::print(", ");
        std::print("{}", programs_to_load[i]);
    }
    std::println("");

    // Helper: check if program should be loaded
    auto should_load = [&](const char *prog_name) {
        return std::ranges::find(programs_to_load, prog_name) !=
               programs_to_load.end();
    };

    // Configure autoload for each discovered program
    for (const auto &prog : available_programs) {
        opened.set_autoload(prog.c_str(), should_load(prog.c_str()));
    }

    // Setup pid
    opened->bss->mypid = getpid();

    // Continue with load and attach
    auto attached_result =
        std::move(opened)
            .load()
            .and_then([](auto loaded) { return loaded.attach(); })
            .transform_error(bs::detail::log_bpf_error());

    if (!attached_result) {
        std::println(stderr, "Failed to load/attach BPF programs");
        return 1;
    }

    auto attached = std::move(attached_result.value());

    if (signal(SIGINT, sig_int) == SIG_ERR) {
        std::print(stderr, "can't set signal handler: {}", strerror(errno));
        return -1;
    }

    std::println("Successfully started! Please run `sudo cat "
                 "/sys/kernel/debug/tracing/trace_pipe` "
                 "to see output of the BPF programs.");

    while (!stop) {
        // std::print(stderr, ".");
        sleep(1);
    }

    return 0;
}
