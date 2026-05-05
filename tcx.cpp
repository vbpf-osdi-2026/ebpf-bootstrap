#include "bootstrap.hpp"
#include "tcx.skel.h"

#include <chrono>
#include <csignal>
#include <print>
#include <thread>
#include <unistd.h>

#include <bpf/bpf.h>
#include <net/if.h>

static volatile bool exiting = false;

static void sig_handler(int sig)
{
    exiting = true;
}

struct traffic_stats {
    uint64_t ingress_packets;
    uint64_t ingress_bytes;
    uint64_t egress_packets;
    uint64_t egress_bytes;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t icmp_packets;
    uint64_t other_packets;
};

static struct bpf_link* attach_tcx_prog(int ifindex, const struct bpf_program *prog, bool ingress)
{
    // Use proper TCX attachment API
    struct bpf_tcx_opts opts = {
        .sz = sizeof(opts),
        .flags = 0,
        .relative_fd = 0,
        .relative_id = 0,
        .expected_revision = 0,
    };

    struct bpf_link *link = bpf_program__attach_tcx(prog, ifindex, &opts);
    long err = libbpf_get_error(link);
    if (err) {
        // libbpf_get_error() returns negative errno and sets errno as well
        int saved = errno;
        std::print(stderr, "Failed to attach TCX program ({}): {} ({})\n",
                   ingress ? "ingress" : "egress", saved, strerror(saved));
        return nullptr;
    }

    std::print("Successfully attached TCX {} program to ifindex {}\n",
               ingress ? "ingress" : "egress", ifindex);
    return link;
}

static void detach_tcx_prog(struct bpf_link *link, bool ingress)
{
    if (!link)
        return;

    // Use proper link destruction for TCX programs
    bpf_link__destroy(link);

    std::print("Successfully detached TCX {} program\n",
               ingress ? "ingress" : "egress");
}

static void print_stats(const traffic_stats& stats)
{
    std::print("\n=== TCX-BPF Traffic Statistics ===\n");
    std::print("Ingress: {} packets, {} bytes\n",
               stats.ingress_packets, stats.ingress_bytes);
    std::print("Egress:  {} packets, {} bytes\n",
               stats.egress_packets, stats.egress_bytes);
    std::print("Protocols - TCP: {}, UDP: {}, ICMP: {}, Other: {}\n",
               stats.tcp_packets, stats.udp_packets,
               stats.icmp_packets, stats.other_packets);

    uint64_t total_packets = stats.ingress_packets + stats.egress_packets;
    uint64_t total_bytes = stats.ingress_bytes + stats.egress_bytes;

    if (total_packets > 0) {
        std::print("Total: {} packets, {} bytes (avg: {} bytes/packet)\n",
                   total_packets, total_bytes, total_bytes / total_packets);
    }
}

int main(int argc, char** argv)
{
    const char* iface = "lo"; // Default to loopback

    if (argc > 1) {
        iface = argv[1];
    }

    int ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        std::print(stderr, "Interface '{}' not found\n", iface);
        return 1;
    }

    std::print("Attaching TCX-BPF program to interface {} (index {})\n", iface, ifindex);

    bs::set_print();

    auto skel_builder = bs::SkelBuilder<tcx_bpf>{};
    auto skel_result = skel_builder.open_and_load()
        .transform_error([](auto ec) {
            std::print(stderr, "Failed to open and load BPF skeleton: {}\n", ec.message());
            return ec;
        });

    if (!skel_result) {
        return 1;
    }

    auto skel_loaded = std::move(skel_result.value());

    // Initialize traffic stats map
    uint32_t key = 0;
    traffic_stats zero_stats = {};
    if (bpf_map_update_elem(bpf_map__fd(skel_loaded->maps.traffic_map),
                           &key, &zero_stats, BPF_ANY)) {
        std::print(stderr, "Failed to initialize traffic stats\n");
        return 1;
    }

    // Attach ingress program
    struct bpf_link *ingress_link = attach_tcx_prog(ifindex, skel_loaded->progs.tcx_ingress, true);
    if (!ingress_link) {
        return 1;
    }
    // keep consistency with other examples: record in skel links
    skel_loaded->links.tcx_ingress = ingress_link;

    // Attach egress program
    struct bpf_link *egress_link = attach_tcx_prog(ifindex, skel_loaded->progs.tcx_egress, false);
    if (!egress_link) {
        detach_tcx_prog(ingress_link, true);
        return 1;
    }
    skel_loaded->links.tcx_egress = egress_link;

    std::print("Successfully attached TCX-BPF ingress and egress programs\n");
    std::print("Monitoring traffic on interface {}...\n", iface);
    std::print("Press Ctrl-C to stop\n\n");

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    while (!exiting) {
        traffic_stats stats;

        if (bpf_map_lookup_elem(bpf_map__fd(skel_loaded->maps.traffic_map),
                               &key, &stats) == 0) {
            print_stats(stats);
        }

        std::this_thread::sleep_for(std::chrono::seconds(2));
    }

    std::print("\nDetaching TCX-BPF programs...\n");
    detach_tcx_prog(ingress_link, true);   // ingress
    skel_loaded->links.tcx_ingress = nullptr;
    detach_tcx_prog(egress_link, false);   // egress
    skel_loaded->links.tcx_egress = nullptr;

    // Print final stats
    traffic_stats final_stats;
    if (bpf_map_lookup_elem(bpf_map__fd(skel_loaded->maps.traffic_map),
                           &key, &final_stats) == 0) {
        std::print("\n=== Final Statistics ===\n");
        print_stats(final_stats);
    }

    return 0;
}
