// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 IPADS */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("struct_ops/ssthresh")
u32 ssthresh(struct sock *sk) {
    return 10;
}

SEC("struct_ops/cong_avoid")
void cong_avoid(struct sock *sk, u32 acked, u32 in_flight) {
    (void)sk;
    (void)acked;
    (void)in_flight;
}

SEC("struct_ops/set_state")
void set_state(struct sock *sk, u8 state) {
    (void)sk;
    (void)state;
}

SEC("struct_ops/cwnd_event")
void cwnd_event(struct sock *sk, enum tcp_ca_event event) {
    (void)sk;
    (void)event;
}

SEC("struct_ops/in_ack_event")
void in_ack_event(struct sock *sk, u32 flags) {
    (void)sk;
    (void)flags;
}

SEC("struct_ops/pkts_acked")
void pkts_acked(struct sock *sk, const struct ack_sample *sample) {
    (void)sk;
    (void)sample;
}

SEC("struct_ops/min_tso_segs")
u32 min_tso_segs(struct sock *sk) {
    (void)sk;
    return 1;
}

SEC("struct_ops/cong_control")
void cong_control(struct sock *sk, u32 ack, int in_flight,
                 const struct rate_sample *rs) {
    (void)sk;
    (void)ack;
    (void)in_flight;
    (void)rs;
}

SEC("struct_ops/undo_cwnd")
u32 undo_cwnd(struct sock *sk) {
    (void)sk;
    return 2;
}

SEC("struct_ops/sndbuf_expand")
u32 sndbuf_expand(struct sock *sk) {
    (void)sk;
    return 3;
}

/* Use direct tcp_congestion_ops here. Using bpf_struct_ops_tcp_congestion_ops
 * directly keeps examples simple, but this repo's libbpf/clang pair can hit
 * nested-struct relocation issues for older wrapper layouts.
 */
SEC(".struct_ops")
struct tcp_congestion_ops ebpf_conflict_ops_A = {
    .ssthresh = (void *)ssthresh,
    .cong_avoid = (void *)cong_avoid,
    .set_state = (void *)set_state,
    .cwnd_event = (void *)cwnd_event,
    .in_ack_event = (void *)in_ack_event,
    .pkts_acked = (void *)pkts_acked,
    .min_tso_segs = (void *)min_tso_segs,
    .cong_control = (void *)cong_control,
    .undo_cwnd = (void *)undo_cwnd,
    .sndbuf_expand = (void *)sndbuf_expand,
    .name = "ebpf_conflict",
};
