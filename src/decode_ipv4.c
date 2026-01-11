#include "decode.h"
#include <arpa/inet.h>
#include <string.h>

static void map_v4_to_v6(struct in6_addr *out, uint32_t v4_net_order) {
    memset(out, 0, sizeof(*out));
    out->s6_addr[10] = 0xff;
    out->s6_addr[11] = 0xff;
    // v4 bytes already in network order
    memcpy(&out->s6_addr[12], &v4_net_order, 4);
}

int parse_ipv4(PacketView *pv) {
    if (pv->len < pv->l3_off + (int)sizeof(struct iphdr)) return -1;

    pv->ip_version = 4;
    pv->ip4 = (const struct iphdr*)(pv->buf + pv->l3_off);

    int ihl = pv->ip4->ihl * 4;
    if (ihl < (int)sizeof(struct iphdr)) return -1;
    if (pv->len < pv->l3_off + ihl) return -1;

    pv->ip_proto = pv->ip4->protocol;

    map_v4_to_v6(&pv->src_ip6, pv->ip4->saddr);
    map_v4_to_v6(&pv->dst_ip6, pv->ip4->daddr);

    pv->l4_off = pv->l3_off + ihl;
    return 0;
}