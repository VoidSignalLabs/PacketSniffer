#pragma once
#include <stdint.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <linux/if_ether.h>

typedef struct PacketView {
    const uint8_t *buf;
    int len;

    // offsets
    int l2_off, l3_off, l4_off, l7_off;

    // L2
    const struct ethhdr *eth;
    int ethertype;

    // L3
    int ip_version;               // 4 or 6
    const struct iphdr *ip4;
    const struct ip6_hdr *ip6;
    uint8_t ip_proto;             // IPPROTO_TCP, IPPROTO_UDP, etc.

    // addresses normalized into v6 storage (IPv4 mapped ::ffff:a.b.c.d)
    struct in6_addr src_ip6;
    struct in6_addr dst_ip6;

    // L4
    const struct tcphdr *tcp;
    const struct udphdr *udp;
    int src_port;
    int dst_port;

    // L7 payload
    const uint8_t *payload;
    int payload_len;

} PacketView;

typedef struct Filter {
    int enabled;

    int only_ipv4;
    int only_ipv6;

    int only_tcp;
    int only_udp;

    int port_enabled;
    int port;        // match either src or dst

    int sport_enabled;
    int sport;

    int dport_enabled;
    int dport;

    int host_enabled;            // either side matches
    struct in6_addr host_ip6;
} Filter;

typedef struct OutputCfg {
    int summary;      // default 1
    int verbose;      // later
    int timestamps;
    int detail;
} OutputCfg;

typedef struct Config {
    const char *iface;
    Filter filter;
    OutputCfg out;
} Config;

// utils
int packet_matches_filter(const PacketView *pv, const Filter *f);
void print_summary_line(const PacketView *pv);
int parse_ip_to_in6(const char *s, struct in6_addr *out);

// capture
int capture_loop_rawsock(const Config *cfg);

// decode
int decode_packet(PacketView *pv);

// dissectors
const char* app_name_for_packet(const PacketView *pv);
void run_app_dissector(const PacketView *pv, const Config *cfg);