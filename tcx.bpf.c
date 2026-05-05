#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMP 1

// TC action return values
#define TC_ACT_UNSPEC      (-1)
#define TC_ACT_OK          0
#define TC_ACT_RECLASSIFY  1
#define TC_ACT_SHOT        2
#define TC_ACT_PIPE        3
#define TC_ACT_STOLEN      4
#define TC_ACT_QUEUED      5
#define TC_ACT_REPEAT      6
#define TC_ACT_REDIRECT    7

struct traffic_stats {
    __u64 ingress_packets;
    __u64 ingress_bytes;
    __u64 egress_packets;
    __u64 egress_bytes;
    __u64 tcp_packets;
    __u64 udp_packets;
    __u64 icmp_packets;
    __u64 other_packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct traffic_stats);
} traffic_map SEC(".maps");

static __always_inline int parse_and_track_packet(struct __sk_buff *skb, __u8 direction)
{
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;
    struct ethhdr *eth = data;
    struct traffic_stats *stats;
    __u32 key = 0;

    if (data + sizeof(*eth) > data_end)
        return TC_ACT_OK;

    stats = bpf_map_lookup_elem(&traffic_map, &key);
    if (!stats)
        return TC_ACT_OK;

    __u64 packet_len = skb->len;

    // Update direction stats
    if (direction == 0) { // ingress
        __sync_fetch_and_add(&stats->ingress_packets, 1);
        __sync_fetch_and_add(&stats->ingress_bytes, packet_len);
    } else { // egress
        __sync_fetch_and_add(&stats->egress_packets, 1);
        __sync_fetch_and_add(&stats->egress_bytes, packet_len);
    }

    // Parse IP packets
    if (bpf_ntohs(eth->h_proto) == ETH_P_IP) {
        struct iphdr *ip = data + sizeof(*eth);
        if (data + sizeof(*eth) + sizeof(*ip) > data_end)
            return TC_ACT_OK;

        // Ensure IPv4 header length is within packet bounds
        __u32 ihl_bytes = (__u32)ip->ihl * 4;
        if (ihl_bytes < sizeof(*ip))
            return TC_ACT_OK;
        if (data + sizeof(*eth) + ihl_bytes > data_end)
            return TC_ACT_OK;

        // Parse transport headers
        void *transport_hdr = data + sizeof(*eth) + ihl_bytes;

        switch (ip->protocol) {
        case IPPROTO_TCP: {
            __sync_fetch_and_add(&stats->tcp_packets, 1);
            struct tcphdr *tcp = transport_hdr;
            if (transport_hdr + sizeof(*tcp) <= data_end) {
                bpf_printk("TCX %s: TCP %pI4:%d -> %pI4:%d\n",
                          direction ? "EGRESS" : "INGRESS",
                          &ip->saddr, bpf_ntohs(tcp->source),
                          &ip->daddr, bpf_ntohs(tcp->dest));
            }
            break;
        }
        case IPPROTO_UDP: {
            __sync_fetch_and_add(&stats->udp_packets, 1);
            struct udphdr *udp = transport_hdr;
            if (transport_hdr + sizeof(*udp) <= data_end) {
                bpf_printk("TCX %s: UDP %pI4:%d -> %pI4:%d\n",
                          direction ? "EGRESS" : "INGRESS",
                          &ip->saddr, bpf_ntohs(udp->source),
                          &ip->daddr, bpf_ntohs(udp->dest));
            }
            break;
        }
        case IPPROTO_ICMP:
            __sync_fetch_and_add(&stats->icmp_packets, 1);
            bpf_printk("TCX %s: ICMP %pI4 -> %pI4\n",
                      direction ? "EGRESS" : "INGRESS",
                      &ip->saddr, &ip->daddr);
            break;
        default:
            __sync_fetch_and_add(&stats->other_packets, 1);
            break;
        }
    }

    return TC_ACT_OK;
}

SEC("tcx/ingress")
int tcx_ingress(struct __sk_buff *skb)
{
    return parse_and_track_packet(skb, 0);
}

SEC("tcx/egress")
int tcx_egress(struct __sk_buff *skb)
{
    return parse_and_track_packet(skb, 1);
}

char LICENSE[] SEC("license") = "GPL";
