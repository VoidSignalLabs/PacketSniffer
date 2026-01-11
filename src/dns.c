#include "sniffer.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct dns_hdr {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} dns_hdr_t;
#pragma pack(pop)

static int dns_read_name(const uint8_t *msg, int msg_len, int *off_io, char *out, int out_len) {
    int off = *off_io;
    int out_i = 0;
    int jumped = 0;
    int jump_off = -1;
    int steps = 0;

    while (1) {
        if (steps++ > 512) return -1;
        if (off < 0 || off >= msg_len) return -1;

        uint8_t len = msg[off];

        // compression pointer
        if ((len & 0xC0) == 0xC0) {
            if (off + 1 >= msg_len) return -1;
            int ptr = ((len & 0x3F) << 8) | msg[off + 1];
            if (ptr < 0 || ptr >= msg_len) return -1;
            if (!jumped) { jump_off = off + 2; jumped = 1; }
            off = ptr;
            continue;
        }

        if (len == 0) { off += 1; break; }

        off += 1;
        if (off + len > msg_len) return -1;

        if (out_i && out_i < out_len - 1) out[out_i++] = '.';
        for (int i = 0; i < len; i++) {
            if (out_i >= out_len - 1) return -1;
            out[out_i++] = (char)msg[off + i];
        }
        off += len;
    }

    out[out_i] = '\0';
    *off_io = jumped ? jump_off : off;
    return 0;
}

static void dns_print_flags(uint16_t flags_net) {
    uint16_t f = ntohs(flags_net);
    int qr = (f >> 15) & 1;
    int rcode = f & 0xF;
    int rd = (f >> 8) & 1;
    int ra = (f >> 7) & 1;
    printf("  DNS %s rcode=%d rd=%d ra=%d\n", qr ? "RESP" : "QUERY", rcode, rd, ra);
}

void dns_dissect(const PacketView *pv, const Config *cfg) {
    (void)cfg;

    if (!pv->payload || pv->payload_len < (int)sizeof(dns_hdr_t)) return;
    const uint8_t *p = pv->payload;
    int plen = pv->payload_len;

    const dns_hdr_t *dns = (const dns_hdr_t*)p;

    uint16_t id = ntohs(dns->id);
    uint16_t qd = ntohs(dns->qdcount);
    uint16_t an = ntohs(dns->ancount);

    printf("  DNS id=0x%04x qd=%u an=%u\n", id, qd, an);
    dns_print_flags(dns->flags);

    int off = (int)sizeof(dns_hdr_t);

    // Questions
    for (uint16_t i = 0; i < qd; i++) {
        char qname[256];
        if (dns_read_name(p, plen, &off, qname, sizeof(qname)) != 0) return;
        if (off + 4 > plen) return;

        uint16_t qtype = ntohs(*(const uint16_t*)(p + off));
        uint16_t qclass = ntohs(*(const uint16_t*)(p + off + 2));
        off += 4;

        printf("    Q: %s type=%u class=%u\n", qname, qtype, qclass);
    }

    // Answers (A + AAAA)
    for (uint16_t i = 0; i < an; i++) {
        char name[256];
        if (dns_read_name(p, plen, &off, name, sizeof(name)) != 0) return;
        if (off + 10 > plen) return;

        uint16_t type  = ntohs(*(const uint16_t*)(p + off));
        uint16_t class = ntohs(*(const uint16_t*)(p + off + 2));
        uint32_t ttl   = ntohl(*(const uint32_t*)(p + off + 4));
        uint16_t rdlen = ntohs(*(const uint16_t*)(p + off + 8));
        off += 10;

        if (off + rdlen > plen) return;

        if (type == 1 && rdlen == 4) {
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, p + off, ip, sizeof(ip));
            printf("    A: %s -> %s ttl=%u class=%u\n", name, ip, ttl, class);
        } else if (type == 28 && rdlen == 16) {
            char ip6[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, p + off, ip6, sizeof(ip6));
            printf("    AAAA: %s -> %s ttl=%u class=%u\n", name, ip6, ttl, class);
        } else {
            printf("    RR: %s type=%u rdlen=%u ttl=%u (skipped)\n", name, type, rdlen, ttl);
        }

        off += rdlen;
    }
}