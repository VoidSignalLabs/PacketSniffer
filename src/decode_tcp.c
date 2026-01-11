#include "decode.h"
#include <arpa/inet.h>

int parse_tcp(PacketView *pv) {
    if (pv->len < pv->l4_off + (int)sizeof(struct tcphdr)) return -1;

    pv->tcp = (const struct tcphdr*)(pv->buf + pv->l4_off);

    int doff = pv->tcp->doff * 4;
    if (doff < (int)sizeof(struct tcphdr)) return -1;
    if (pv->len < pv->l4_off + doff) return -1;

    pv->src_port = ntohs(pv->tcp->source);
    pv->dst_port = ntohs(pv->tcp->dest);

    pv->l7_off = pv->l4_off + doff;
    if (pv->len < pv->l7_off) return -1;

    pv->payload = pv->buf + pv->l7_off;
    pv->payload_len = pv->len - pv->l7_off;
    return 0;
}