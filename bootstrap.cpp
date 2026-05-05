// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
/* Copyright (c) 2025 IPADS */

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <print>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "bootstrap.hpp"
#include "bootstrap.h"
#include "bootstrap.skel.h"

using namespace std::chrono_literals;

struct Config {
    bool verbose = false;
    long min_duration_ms = 0;
};

static Config config;
static volatile bool exiting = false;

static void sig_handler(int sig) {
    exiting = true;
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
    const struct event *e = static_cast<const struct event *>(data);
    
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    auto tm = *std::localtime(&time_t_now);
    
    char ts[32];
    std::strftime(ts, sizeof(ts), "%H:%M:%S", &tm);

    if (e->exit_event) {
        std::printf("%-8s %-5s %-16s %-7d %-7d [%u]", ts, "EXIT", e->comm, e->pid, e->ppid, e->exit_code);
        if (e->duration_ns) {
            std::printf(" (%llums)", e->duration_ns / 1000000);
        }
        std::printf("\n");
    } else {
        std::printf("%-8s %-5s %-16s %-7d %-7d %s\n", ts, "EXEC", e->comm, e->pid, e->ppid, e->filename);
    }

    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
    if (level == LIBBPF_DEBUG && !config.verbose) {
        return 0;
    }
    return std::vfprintf(stderr, format, args);
}

void print_usage(const char *prog_name) {
    std::println("BPF bootstrap demo application.\n");
    std::println("It traces process start and exits and shows associated");
    std::println("information (filename, process duration, PID and PPID, etc).\n");
    std::println("USAGE: {} [-d <min-duration-ms>] [-v]", prog_name);
    std::println("");
    std::println("  -v, --verbose    Verbose debug output");
    std::println("  -d, --duration   Minimum process duration (ms) to report");
    std::println("  -h, --help       Show this help message");
}

bool parse_args(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "-v") == 0 || std::strcmp(argv[i], "--verbose") == 0) {
            config.verbose = true;
        } else if (std::strcmp(argv[i], "-d") == 0 || std::strcmp(argv[i], "--duration") == 0) {
            if (i + 1 >= argc) {
                std::println(stderr, "Error: -d/--duration requires a value");
                return false;
            }
            config.min_duration_ms = std::strtol(argv[++i], nullptr, 10);
            if (config.min_duration_ms <= 0) {
                std::println(stderr, "Error: Invalid duration: {}", argv[i]);
                return false;
            }
        } else if (std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            std::exit(0);
        } else {
            std::println(stderr, "Error: Unknown option: {}", argv[i]);
            return false;
        }
    }
    return true;
}

int main(int argc, char **argv) {
    if (!parse_args(argc, argv)) {
        print_usage(argv[0]);
        return 1;
    }

    /* Set up libbpf debug output */
    libbpf_set_print(libbpf_print_fn);

    /* Cleaner handling of Ctrl-C */
    std::signal(SIGINT, sig_handler);
    std::signal(SIGTERM, sig_handler);

    /* Open, configure, and load BPF application */
    auto skel_result = bs::SkelBuilder<bootstrap_bpf>{}
        .open()
        .transform_error(bs::detail::log_bpf_error());
    
    if (!skel_result) {
        std::println(stderr, "Failed to open BPF skeleton");
        return 1;
    }

    auto skel = std::move(skel_result.value());

    /* Parameterize BPF code with minimum duration parameter */
    skel->rodata->min_duration_ns = config.min_duration_ms * 1000000ULL;

    /* Load & verify BPF programs */
    auto loaded_result = skel.load().transform_error(bs::detail::log_bpf_error());
    if (!loaded_result) {
        std::println(stderr, "Failed to load and verify BPF skeleton");
        return 1;
    }

    auto loaded = std::move(loaded_result.value());

    /* Attach tracepoints */
    auto attached_result = loaded.attach().transform_error(bs::detail::log_bpf_error());
    if (!attached_result) {
        std::println(stderr, "Failed to attach BPF skeleton");
        return 1;
    }

    auto attached = std::move(attached_result.value());

    /* Set up ring buffer polling */
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(attached->maps.rb), handle_event, nullptr, nullptr);
    if (!rb) {
        std::println(stderr, "Failed to create ring buffer");
        return 1;
    }

    /* Process events */
    std::println("%-8s %-5s %-16s %-7s %-7s %s", "TIME", "EVENT", "COMM", "PID", "PPID", "FILENAME/EXIT CODE");
    
    int err = 0;
    while (!exiting) {
        err = ring_buffer__poll(rb, 100 /* timeout, ms */);
        /* Ctrl-C will cause -EINTR */
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            std::println("Error polling ring buffer: {}", err);
            break;
        }
    }

    /* Clean up */
    ring_buffer__free(rb);

    return err < 0 ? -err : 0;
}