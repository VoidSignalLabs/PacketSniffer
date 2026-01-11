#include "decode.h"
#include <string.h>

int parse_ipv6(PacketView *pv) {
    if (pv->len < pv->l3_off + (int)sizeof(struct ip6_hdr)) return -1;

    pv->ip_version = 6;
    pv->ip6 = (const struct ip6_hdr*)(pv->buf + pv->l3_off);

    pv->ip_proto = pv->ip6->ip6_nxt;

    pv->src_ip6 = pv->ip6->ip6_src;
    pv->dst_ip6 = pv->ip6->ip6_dst;

    pv->l4_off = pv->l3_off + 40; // extension headers later
    if (pv->len < pv->l4_off) return -1;
    return 0;
}