#include "decode.h"
#include <arpa/inet.h>

int parse_udp(PacketView *pv) {
    if (pv->len < pv->l4_off + (int)sizeof(struct udphdr)) return -1;

    pv->udp = (const struct udphdr*)(pv->buf + pv->l4_off);

    pv->src_port = ntohs(pv->udp->source);
    pv->dst_port = ntohs(pv->udp->dest);

    pv->l7_off = pv->l4_off + (int)sizeof(struct udphdr);
    if (pv->len < pv->l7_off) return -1;

    pv->payload = pv->buf + pv->l7_off;
    pv->payload_len = pv->len - pv->l7_off;
    return 0;
}