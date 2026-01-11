#include "decode.h"
#include <arpa/inet.h>
#include <string.h>

int parse_ethernet(PacketView *pv) {
    if (pv->len < (int)sizeof(struct ethhdr)) return -1;

    pv->eth = (const struct ethhdr*)(pv->buf);
    pv->ethertype = ntohs(pv->eth->h_proto);

    pv->l3_off = (int)sizeof(struct ethhdr);
    return 0;
}