/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __XDP_HELPERS_H__
#define __XDP_HELPERS_H__

#include <linux/types.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>

#define XDP_DNS_PORT 53
#define XDP_DNS_MAX_FRAME_BYTES 512

static __always_inline int xdp_ipv4_matches_cidr(__be32 ip_be,
                                                 __be32 net_be,
                                                 __u8 prefix_len)
{
    __u32 shift;
    __u32 mask_host;
    __u32 ip_host = bpf_ntohl(ip_be);
    __u32 net_host = bpf_ntohl(net_be);

    if (prefix_len == 0)
        return 1;
    if (prefix_len > 32)
        return 0;

    shift = 32 - prefix_len;
    mask_host = (~0U) << shift;
    return (ip_host & mask_host) == (net_host & mask_host);
}

static __always_inline int xdp_is_syn_only(const struct tcphdr *tcph)
{
    if (!tcph)
        return 0;
    return (tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin) ? 1 : 0;
}

static __always_inline int xdp_is_oversized_dns(const struct udphdr *udph,
                                                __u64 pkt_len)
{
    if (!udph)
        return 0;
    return (udph->source == bpf_htons(XDP_DNS_PORT) &&
            pkt_len > XDP_DNS_MAX_FRAME_BYTES) ? 1 : 0;
}

static __always_inline void xdp_accum_stats(struct pkt_stats *dst,
                                            const struct pkt_stats *src)
{
    if (!dst || !src)
        return;

    dst->rx_packets += src->rx_packets;
    dst->rx_bytes += src->rx_bytes;
    dst->tcp_packets += src->tcp_packets;
    dst->udp_packets += src->udp_packets;
    dst->icmp_packets += src->icmp_packets;
    dst->dropped_packets += src->dropped_packets;
}

#endif /* __XDP_HELPERS_H__ */
