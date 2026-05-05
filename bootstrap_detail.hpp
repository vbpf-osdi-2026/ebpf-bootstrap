#pragma once

#include <bpf/libbpf.h>
#include <print>
#include <system_error>

namespace bs {

namespace detail {
static inline int print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    return vfprintf(stderr, format, args);
}

// Reusable error logging function
static inline auto log_error(const char* context) {
    return [context](const std::error_code& err) {
        std::println(stderr, "{}: {}", context, err.value());
        return err;
    };
}

// Shorthand for common BPF setup error
static inline auto log_bpf_error() {
    return log_error("Failed to setup BPF");
}
} // namespace detail

} // namespace bs
