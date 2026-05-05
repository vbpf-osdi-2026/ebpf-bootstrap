#pragma once

#include <cassert>
#include <concepts>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>

#include <bpf/libbpf.h>

#include "bootstrap_detail.hpp"

// Forward declaration
struct bpf_object_open_opts;

namespace bs {

template <typename T>
concept BpfSkel =
    requires(T *skel, const struct bpf_object_open_opts *opts, size_t *sz) {
        { T::open(opts) } -> std::same_as<T *>;
        { T::open_and_load() } -> std::same_as<T *>;
        { T::load(skel) } -> std::same_as<int>;
        { T::attach(skel) } -> std::same_as<int>;
        { T::detach(skel) } -> std::same_as<void>;
        { T::destroy(skel) } -> std::same_as<void>;
        { T::elf_bytes(sz) } -> std::same_as<const void *>;
        { skel->maps };
        { skel->progs };
        { skel->links };
    };

template <BpfSkel T>
class SkelBuilder;

template <BpfSkel T>
class Skel;

template <BpfSkel T>
class SkelLoaded;

template <BpfSkel T>
class SkelAttached;

namespace detail {
template <BpfSkel T>
struct SkelDeleter {
    void operator()(T *skel) const {
        if (skel) {
            T::destroy(skel);
        }
    }
};

template <BpfSkel T>
using SkelPtr = std::unique_ptr<T, SkelDeleter<T>>;
} // namespace detail

template <BpfSkel T>
class Skel {
    friend class SkelBuilder<T>;
    friend class SkelLoaded<T>;

  private:
    detail::SkelPtr<T> skel;

    // only callable by SkelBuilder
    explicit Skel(T *s) : skel(s) {}

  public:
    Skel(const Skel &) = delete;
    Skel &operator=(const Skel &) = delete;

    Skel(Skel &&) = default;
    Skel &operator=(Skel &&) = default;

    Skel& set_autoload(const char* prog_name, bool autoload) {
        struct bpf_program *prog = bpf_object__find_program_by_name(skel->obj, prog_name);
        if (!prog) {
            fprintf(stderr, "Warning: Program '%s' not found\n", prog_name);
            return *this;
        }
        bpf_program__set_autoload(prog, autoload);
        return *this;
    }

    [[nodiscard]]
    std::expected<SkelLoaded<T>, std::error_code> load() {
        int err = T::load(skel.get());
        if (err) {
            return std::unexpected(
                std::error_code(-err, std::system_category()));
        }
        return SkelLoaded<T>(std::move(skel));
    }

    const void *elf_bytes(size_t *sz) { return T::elf_bytes(sz); }

    auto operator->(this auto &&self) { return self.skel.get(); }
};

template <BpfSkel T>
class SkelLoaded {
    friend class SkelBuilder<T>;
    friend class Skel<T>;
    friend class SkelAttached<T>;

  private:
    detail::SkelPtr<T> skel;

    explicit SkelLoaded(T *s) : skel(s) {}
    explicit SkelLoaded(detail::SkelPtr<T> &&s) : skel(std::move(s)) {}

  public:
    SkelLoaded(const SkelLoaded &) = delete;
    SkelLoaded &operator=(const SkelLoaded &) = delete;

    SkelLoaded(SkelLoaded &&) = default;
    SkelLoaded &operator=(SkelLoaded &&) = default;

    [[nodiscard]]
    std::expected<SkelAttached<T>, std::error_code> attach() {
        int err = T::attach(skel.get());
        if (err) {
            return std::unexpected(
                std::error_code(-err, std::system_category()));
        }
        return SkelAttached<T>(std::move(skel));
    }

    auto operator->(this auto &&self) { return self.skel.get(); }
};

template <BpfSkel T>
class SkelAttached {
    friend class SkelLoaded<T>;

  private:
    detail::SkelPtr<T> skel;
    explicit SkelAttached(detail::SkelPtr<T> &&s) : skel(std::move(s)) {}

  public:
    SkelAttached(const SkelAttached &) = delete;
    SkelAttached &operator=(const SkelAttached &) = delete;

    SkelAttached(SkelAttached &&) = default;
    SkelAttached &operator=(SkelAttached &&) = default;

    ~SkelAttached() { detach(); }

    void detach() {
        if (skel) {
            T::detach(skel.get());
        }
    }

    auto operator->(this auto &&self) { return self.skel.get(); }
};

template <BpfSkel T>
class SkelBuilder {
  private:
    using OptsType = struct bpf_object_open_opts;
    std::optional<OptsType> opts;

    void ensure_opts() {
        if (opts)
            return;

        opts.emplace();
        opts->sz = sizeof(*opts);
    }

    template <auto... Members, typename... Vals>
        requires(sizeof...(Members) != 0) &&
                (sizeof...(Members) == sizeof...(Vals))
    SkelBuilder &set_opt(Vals &&...values) {
        ensure_opts();
        (((*opts).*Members = std::forward<Vals>(values)), ...);
        return *this;
    }

  public:
    SkelBuilder() = default;
    explicit SkelBuilder(const OptsType opts) : opts{opts} {}

    SkelBuilder &with_sz(size_t sz) { return set_opt<&OptsType::sz>(sz); }

    SkelBuilder &with_object_name(const char *name) {
        return set_opt<&OptsType::object_name>(name);
    }

    SkelBuilder &with_relaxed_maps(bool relaxed) {
        return set_opt<&OptsType::relaxed_maps>(relaxed);
    }

    SkelBuilder &with_pin_root_path(const char *path) {
        return set_opt<&OptsType::pin_root_path>(path);
    }

    SkelBuilder &with_kconfig(const char *kconfig) {
        return set_opt<&OptsType::kconfig>(kconfig);
    }

    SkelBuilder &with_btf_custom_path(const char *path) {
        return set_opt<&OptsType::btf_custom_path>(path);
    }

    SkelBuilder &with_kernel_log_level(__u32 level) {
        return set_opt<&OptsType::kernel_log_level>(level);
    }

    // Note: with_bpf_token_path() removed due to compatibility issues
    // bpf_token_path is a very recent addition to libbpf

    SkelBuilder &with_kernel_log_buf(std::span<char> buf) {
        return set_opt<&OptsType::kernel_log_buf, &OptsType::kernel_log_size>(
            buf.data(), buf.size());
    }

    std::expected<Skel<T>, std::error_code> open() {
        auto opts = this->opts;
        T *opened_skel = T::open(opts ? &opts.value() : nullptr);

        if (!opened_skel)
            return std::unexpected(
                std::error_code(errno, std::system_category()));
        return Skel<T>(opened_skel);
    }

    std::expected<SkelLoaded<T>, std::error_code> open_and_load() {
        T *loaded_skel = T::open_and_load();

        if (!loaded_skel)
            return std::unexpected(
                std::error_code(errno, std::system_category()));
        return SkelLoaded<T>(loaded_skel);
    }
};

template <typename F>
    requires std::is_invocable_r_v<int, F, enum libbpf_print_level,
                                   const char *, va_list>
static inline void set_print(F fn) {
    libbpf_set_print(fn);
}

static inline void set_print() { set_print(detail::print_fn); }

} // namespace bs
