# eBPF Bootstrap

Small C++/libbpf examples for compiling, loading, and attaching eBPF
programs. Each example usually has two files:

- `<name>.bpf.c`: kernel-side eBPF program
- `<name>.cpp`: user-space loader that loads and attaches the BPF program

The build generates BPF object files, libbpf skeleton headers, and executable
loaders under `build/`.

## Requirements

Use a recent Linux kernel with BTF enabled. The file below must exist:

```sh
ls /sys/kernel/btf/vmlinux
```

Install the build dependencies. On Ubuntu/Debian:

```sh
sudo apt update
sudo apt install -y clang cmake make pkg-config libelf-dev zlib1g-dev git libbfd-dev libcap-dev llvm-dev openssl libssl-dev ninja-build g++-14
```

On Fedora/RHEL:

```sh
sudo dnf install -y clang cmake make pkgconf elfutils-libelf-devel zlib-devel git gcc-c++ ninja-build
```

Use a C++ compiler with C++23 support, including `<print>`.

This repository builds its own libbpf and bpftool from `third_party/bpftool`.
For a fresh clone, initialize submodules first:

```sh
git submodule update --init --recursive
```

The first CMake configure may also fetch CLI11 for command-line parsing.

## Compile

Configure and build everything:

```sh
CXX=g++-14 cmake -S . -B build -G Ninja
cmake --build build
```

Build one example:

```sh
cmake --build build --target kprobe
cmake --build build --target raw_tracepoint
cmake --build build --target sockfilter
```

Main generated files are placed in `build/`, for example:

- `build/kprobe`: user-space loader executable
- `build/kprobe.bpf.o`: compiled BPF object
- `build/kprobe.skel.h`: generated libbpf skeleton
- `build/vmlinux.h`: generated kernel type header

## Load And Run

Do not load the `.bpf.c` files directly. Run the generated user-space loader;
it opens, verifies, loads, and attaches the eBPF program.

Most examples need root privileges:

```sh
sudo ./build/kprobe
```

In another terminal, read trace output:

```sh
sudo cat /sys/kernel/debug/tracing/trace_pipe
```

If `trace_pipe` is missing, mount debugfs:

```sh
sudo mount -t debugfs none /sys/kernel/debug
```

Stop a running loader with `Ctrl-C`.

## Example Commands

Run the kprobe example and trigger file deletion events:

```sh
# terminal 1
sudo ./build/kprobe
```

```sh
# terminal 2
./trigger_kprobe.sh
```

Load only selected kprobe programs:

```sh
sudo ./build/kprobe --program do_unlinkat
sudo ./build/kprobe --program do_unlinkat_exit
```

Run the socket filter on loopback:

```sh
sudo ./build/sockfilter -i lo
```

Run TC on loopback. This example currently uses loopback interface index `1`:

```sh
sudo ./build/tc
```

Run TCX on a chosen interface:

```sh
sudo ./build/tcx lo
sudo ./build/tcx eth0
```

Run other examples the same way:

```sh
sudo ./build/bootstrap
sudo ./build/fentry
sudo ./build/ksyscall
sudo ./build/raw_tracepoint
sudo ./build/getpid_raw
sudo ./build/perf_tracepoint
sudo ./build/block_trace
sudo ./build/struct_ops_conflict
```

## Tests

After building, run the helper test script as root:

```sh
sudo ./test.sh ./build/kprobe
```

The script runs scale, lifecycle, and namespace checks where available.

## Multi-instance Helpers

Use `multi.sh` to start several copies of the same loader in the current
namespace. The first argument is the instance count, then `--`, then the
loader and its arguments:

```sh
sudo ./multi.sh 4 -- ./build/kprobe
sudo ./multi.sh 8 -- ./build/kprobe --program do_unlinkat
```

The script keeps all instances running until they exit or you press `Ctrl-C`.
On exit, it stops any instances it started.

Use `ns_multi.sh` to start multiple loader instances across normal and nested
BPF namespaces. It requires `build/unshare`, so build the project first. The
arguments are `[program] [instances] [max_ns_level]`:

```sh
sudo ./ns_multi.sh ./build/kprobe 4 2
sudo ./ns_multi.sh ./build/kprobe 8 3
```

Running it without arguments uses the defaults:

```sh
sudo ./ns_multi.sh
```

That command starts 4 instances and spreads them across namespace levels `0`
through `2`, waits 3 seconds, reports how many are still alive, and then
cleans them up.

## Cleanup

Most examples detach automatically when the loader exits. If a failed TC run
leaves state behind, inspect and remove the loopback `clsact` qdisc with `tc`:

```sh
sudo tc filter show dev lo ingress
sudo tc qdisc del dev lo clsact
```
