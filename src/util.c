#include "sniffer.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int in6_equal(const struct in6_addr *a, const struct in6_addr *b) {
    return memcmp(a, b, sizeof(*a)) == 0;
}

int parse_ip_to_in6(const char *s, struct in6_addr *out) {
    // try v4
    struct in_addr v4;
    if (inet_pton(AF_INET, s, &v4) == 1) {
        memset(out, 0, sizeof(*out));
        out->s6_addr[10] = 0xff;
        out->s6_addr[11] = 0xff;
        memcpy(&out->s6_addr[12], &v4, 4);
        return 0;
    }
    // try v6
    if (inet_pton(AF_INET6, s, out) == 1) return 0;
    return -1;
}

int packet_matches_filter(const PacketView *pv, const Filter *f) {
    if (!f->enabled) return 1;

    if (f->only_ipv4 && pv->ip_version != 4) return 0;
    if (f->only_ipv6 && pv->ip_version != 6) return 0;

    if (f->only_tcp && pv->ip_proto != IPPROTO_TCP) return 0;
    if (f->only_udp && pv->ip_proto != IPPROTO_UDP) return 0;

    if (f->port_enabled) {
        if (!(pv->src_port == f->port || pv->dst_port == f->port)) return 0;
    }
    if (f->sport_enabled && pv->src_port != f->sport) return 0;
    if (f->dport_enabled && pv->dst_port != f->dport) return 0;

    if (f->host_enabled) {
        if (!(in6_equal(&pv->src_ip6, &f->host_ip6) || in6_equal(&pv->dst_ip6, &f->host_ip6)))
            return 0;
    }

    return 1;
}

static void ip_to_string(const struct in6_addr *ip, char *out, int out_len) {
    // Detect v4-mapped ::ffff:a.b.c.d
    const uint8_t *b = ip->s6_addr;
    int is_v4mapped = (memcmp(b, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0);
    if (is_v4mapped) {
        struct in_addr v4;
        memcpy(&v4, &b[12], 4);
        inet_ntop(AF_INET, &v4, out, out_len);
    } else {
        inet_ntop(AF_INET6, ip, out, out_len);
    }
}

const char* app_name_for_packet(const PacketView *pv) {
    // Fast hints without running full dissector
    if (pv->ip_proto == IPPROTO_UDP && (pv->src_port == 53 || pv->dst_port == 53)) return "DNS";
    if (pv->ip_proto == IPPROTO_TCP && (pv->src_port == 80 || pv->dst_port == 80)) return "HTTP";
    if (pv->ip_proto == IPPROTO_TCP && (pv->src_port == 443 || pv->dst_port == 443)) return "TLS";
    return NULL;
}

void print_summary_line(const PacketView *pv) {
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    ip_to_string(&pv->src_ip6, src, sizeof(src));
    ip_to_string(&pv->dst_ip6, dst, sizeof(dst));

    const char *l4 = (pv->ip_proto == IPPROTO_TCP) ? "TCP" :
                     (pv->ip_proto == IPPROTO_UDP) ? "UDP" : "IP";

    const char *app = app_name_for_packet(pv);

    // optional timestamp
    // (kept simple; you can switch to clock_gettime later)
    // If you enabled timestamps in config, call a variant that takes cfg.
    // For now, always no timestamp in this minimal scaffold.
    if (pv->src_port || pv->dst_port) {
        if (app)
            printf("IPv%d %s:%d -> %s:%d %s %s\n",
                   pv->ip_version, src, pv->src_port, dst, pv->dst_port, l4, app);
        else
            printf("IPv%d %s:%d -> %s:%d %s\n",
                   pv->ip_version, src, pv->src_port, dst, pv->dst_port, l4);
    } else {
        if (app)
            printf("IPv%d %s -> %s %s %s\n", pv->ip_version, src, dst, l4, app);
        else
            printf("IPv%d %s -> %s %s\n", pv->ip_version, src, dst, l4);
    }
}