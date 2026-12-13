// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#ifndef __BPF_ICMP_FALLBACK__
#define __BPF_ICMP_FALLBACK__
struct icmphdr { __u8 type; __u8 code; __sum16 checksum; __be32 un; };
#endif
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_VLAN_DEPTH 2

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct pkt_stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 tcp_packets;
    __u64 udp_packets;
    __u64 icmp_packets;
    __u64 dropped_packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pkt_stats);
} stats_map SEC(".maps");
#include "xdp_helpers.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __be32);
    __type(value, __u64);
} blocklist_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __be32);
    __type(value, __u64);
} allowlist_map SEC(".maps");


struct hdr_cursor {
    void *pos;
};

static __always_inline int parse_ethhdr(struct hdr_cursor *nh,
                                        void *data_end,
                                        struct ethhdr **ethhdr)
{
    struct ethhdr *eth = nh->pos;
    __be16 eth_type;

    if ((void *)(eth + 1) > data_end)
        return -1;

    nh->pos = eth + 1;
    *ethhdr = eth;
    eth_type = eth->h_proto;

    #pragma unroll
    /* Bounded to MAX_VLAN_DEPTH with data_end check per VLAN tag */
    for (int i = 0; i < MAX_VLAN_DEPTH; i++) {
        if (eth_type != bpf_htons(ETH_P_8021Q) &&
            eth_type != bpf_htons(ETH_P_8021AD))
            break;

        struct vlan_hdr *vlh = nh->pos;
        if ((void *)(vlh + 1) > data_end)
            return -1;

        eth_type = vlh->h_vlan_encapsulated_proto;
        nh->pos = vlh + 1;
    }

    return eth_type;
}

static __always_inline int parse_iphdr(struct hdr_cursor *nh,
                                       void *data_end,
                                       struct iphdr **iphdr)
{
    struct iphdr *iph = nh->pos;
    int hdrsize;

    if ((void *)(iph + 1) > data_end)
        return -1;

    hdrsize = iph->ihl * 4;
    if (!xdp_ipv4_min_hdr_ok(iph) || nh->pos + hdrsize > data_end)
        return -1;

    nh->pos += hdrsize;
    *iphdr = iph;

    return iph->protocol;
}

static __always_inline int parse_tcphdr(struct hdr_cursor *nh,
                                        void *data_end,
                                        struct tcphdr **tcphdr)
{
    struct tcphdr *tcph = nh->pos;
    int len;

    if ((void *)(tcph + 1) > data_end)
        return -1;

    len = tcph->doff * 4;
    if (len < sizeof(*tcph) || nh->pos + len > data_end)
        return -1;

    nh->pos += len;
    *tcphdr = tcph;

    return 0;
}

static __always_inline int parse_udphdr(struct hdr_cursor *nh,
                                        void *data_end,
                                        struct udphdr **udphdr)
{
    struct udphdr *udph = nh->pos;

    if ((void *)(udph + 1) > data_end)
        return -1;

    nh->pos = udph + 1;
    *udphdr = udph;

    return 0;
}

SEC("xdp")
int xdp_inspect_ingress(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct hdr_cursor nh = { .pos = data };
    __u32 key = 0;

    struct pkt_stats *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (!stats)
        return XDP_ABORTED;

    __u64 pkt_len = (__u64)(data_end - data);
    stats->rx_packets++;
    stats->rx_bytes += pkt_len;

    struct ethhdr *eth;
    int eth_type = parse_ethhdr(&nh, data_end, &eth);
    if (eth_type < 0)
        goto drop;

    if (!xdp_is_ipv4_ethertype(eth_type))
        return XDP_PASS;

    struct iphdr *iph;
    int ip_proto = parse_iphdr(&nh, data_end, &iph);
    if (ip_proto < 0)
        goto drop;

    __be32 src_ip = iph->saddr;
    __u64 *allowed_hits = bpf_map_lookup_elem(&allowlist_map, &src_ip);
    if (allowed_hits) {
        __sync_fetch_and_add(allowed_hits, 1);
        return XDP_PASS;
    }

    __u64 *blocked_hits = bpf_map_lookup_elem(&blocklist_map, &src_ip);
    if (blocked_hits) {
        __sync_fetch_and_add(blocked_hits, 1);
        goto drop;
    }

    switch (ip_proto) {
    case IPPROTO_TCP: {
        struct tcphdr *tcph;
        if (parse_tcphdr(&nh, data_end, &tcph) < 0)
            goto drop;

        stats->tcp_packets++;

        if (xdp_is_syn_only(tcph)) {
            __be32 dst_ip = iph->daddr;
            bpf_printk("SYN: %pI4:%d -> %pI4:%d\n",
                       &src_ip, bpf_ntohs(tcph->source),
                       &dst_ip, bpf_ntohs(tcph->dest));
        }
        break;
    }
    case IPPROTO_UDP: {
        struct udphdr *udph;
        if (parse_udphdr(&nh, data_end, &udph) < 0)
            goto drop;

        stats->udp_packets++;

        // Drop oversized DNS responses (potential amplification)
        if (xdp_is_oversized_dns(udph, pkt_len)) {
            bpf_printk("Dropping oversized DNS resp from %pI4 (%llu B)\n",
                       &src_ip, pkt_len);
            goto drop;
        }
        break;
    }
    case IPPROTO_ICMP: {
        struct icmphdr *icmph = nh.pos;
        if ((void *)(icmph + 1) > data_end)
            goto drop;

        stats->icmp_packets++;
        break;
    }
    default:
        break;
    }

    return XDP_PASS;

drop:
    stats->dropped_packets++;
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
