#include "sniffer.h"
#include "decode.h"
#include <string.h>

int decode_packet(PacketView *pv) {
    pv->l2_off = 0;

    if (parse_ethernet(pv) != 0) return -1;

    // L3 parse based on ethertype
    if (pv->ethertype == ETH_P_IP) {
        if (parse_ipv4(pv) != 0) return -1;
    } else if (pv->ethertype == ETH_P_IPV6) {
        if (parse_ipv6(pv) != 0) return -1;
    } else {
        return -1; // ignore non-IP for now (ARP/VLAN later)
    }

    // L4 parse based on ip_proto
    if (pv->ip_proto == IPPROTO_TCP) {
        if (parse_tcp(pv) != 0) return -1;
    } else if (pv->ip_proto == IPPROTO_UDP) {
        if (parse_udp(pv) != 0) return -1;
    } else {
        // ICMP etc later
        pv->src_port = 0;
        pv->dst_port = 0;
        pv->payload = NULL;
        pv->payload_len = 0;
    }

    return 0;
}