#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define BUF_SIZE 65536
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_IPV6 0x86dd
#define IPPROTO_TCP_NUM 6
#define HTTP_PORT 80
#define DNS_PORT 53

// ---------- Utility helpers ----------

static void print_mac(const char *label, const unsigned char mac[6]) {
    printf("%s %.2x:%.2x:%.2x:%.2x:%.2x:%.2x\n",
           label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void print_payload_ascii(const unsigned char *payload, int payload_size) {
    if (payload_size <= 0) return;

    printf("--- Payload Data ---\n");
    for (int i = 0; i < payload_size; i++) {
        unsigned char c = payload[i];
        if (c >= 32 && c <= 126) putchar(c);
        else putchar('.');
    }
    printf("\n--------------------\n");
}

static int compute_payload(const unsigned char *buffer,
                           int packet_size,
                           int headers_size,
                           const unsigned char **payload_out,
                           int *payload_size_out) {
    if (packet_size < headers_size) return -1;
    *payload_out = buffer + headers_size;
    *payload_size_out = packet_size - headers_size;
    return 0;
}

// ---------- DNS parsing ----------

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

static void dns_print_flags(uint16_t flags_net) {
    uint16_t flags = ntohs(flags_net);
    int qr     = (flags >> 15) & 0x1;
    int opcode = (flags >> 11) & 0xF;
    int aa     = (flags >> 10) & 0x1;
    int tc     = (flags >> 9)  & 0x1;
    int rd     = (flags >> 8)  & 0x1;
    int ra     = (flags >> 7)  & 0x1;
    int rcode  = (flags) & 0xF;

    printf("      | DNS: %s opcode=%d rcode=%d (aa=%d tc=%d rd=%d ra=%d)\n",
           qr ? "response" : "query", opcode, rcode, aa, tc, rd, ra);
}

// Reads a DNS name (QNAME) from payload. Supports basic compression pointers.
static int dns_read_name(const unsigned char *msg, int msg_len,
                         int *offset_io, char *out, int out_len) {
    int offset = *offset_io;
    int out_i = 0;
    int jumped = 0;
    int jump_offset = -1;

    // Basic loop guard to avoid weird pointer loops
    int steps = 0;

    while (1) {
        if (steps++ > 512) return -1; // safety guard
        if (offset < 0 || offset >= msg_len) return -1;

        unsigned char len = msg[offset];

        // compression pointer: 11xxxxxx xxxxxxxx
        if ((len & 0xC0) == 0xC0) {
            if (offset + 1 >= msg_len) return -1;
            int ptr = ((len & 0x3F) << 8) | msg[offset + 1];
            if (ptr < 0 || ptr >= msg_len) return -1;

            if (!jumped) {
                jump_offset = offset + 2;
                jumped = 1;
            }
            offset = ptr;
            continue;
        }

        // end of name
        if (len == 0) {
            offset += 1;
            break;
        }

        offset += 1;
        if (offset + len > msg_len) return -1;

        if (out_i && out_i < out_len - 1) out[out_i++] = '.';

        for (int i = 0; i < len; i++) {
            if (out_i >= out_len - 1) return -1;
            out[out_i++] = (char)msg[offset + i];
        }
        offset += len;
    }

    out[out_i] = '\0';
    *offset_io = jumped ? jump_offset : offset;
    return 0;
}

static void handle_dns_payload(const unsigned char *payload, int payload_len) {
    if (payload_len < (int)sizeof(dns_hdr_t)) return;

    const dns_hdr_t *dns = (const dns_hdr_t *)payload;

    uint16_t id      = ntohs(dns->id);
    uint16_t qdcount = ntohs(dns->qdcount);
    uint16_t ancount = ntohs(dns->ancount);
    uint16_t nscount = ntohs(dns->nscount);
    uint16_t arcount = ntohs(dns->arcount);

    printf("      | DNS: id=0x%04x qd=%u an=%u ns=%u ar=%u\n",
           id, qdcount, ancount, nscount, arcount);
    dns_print_flags(dns->flags);

    int off = (int)sizeof(dns_hdr_t);

    for (uint16_t qi = 0; qi < qdcount; qi++) {
        char qname[256];

        if (dns_read_name(payload, payload_len, &off, qname, (int)sizeof(qname)) != 0) {
            printf("      | DNS: (failed to read QNAME)\n");
            return;
        }

        if (off + 4 > payload_len) return;
        uint16_t qtype  = ntohs(*(const uint16_t *)(payload + off));
        uint16_t qclass = ntohs(*(const uint16_t *)(payload + off + 2));
        off += 4;

        // Common qtype: A=1, NS=2, CNAME=5, MX=15, TXT=16, AAAA=28
        printf("      | DNS Question: %s  type=%u class=%u\n", qname, qtype, qclass);
    }

    for (uint16_t ai = 0; ai < ancount; ai++) {
    char name[256];

    if (dns_read_name(payload, payload_len, &off, name, sizeof(name)) != 0)
        return;

    if (off + 10 > payload_len) return;

    uint16_t type  = ntohs(*(uint16_t *)(payload + off));
    uint16_t class = ntohs(*(uint16_t *)(payload + off + 2));
    uint32_t ttl   = ntohl(*(uint32_t *)(payload + off + 4));
    uint16_t rdlen = ntohs(*(uint16_t *)(payload + off + 8));
    off += 10;

    if (off + rdlen > payload_len) return;

    /* A record */
    if (type == 1 && rdlen == 4) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, payload + off, ip, sizeof(ip));
        printf("      | DNS Answer: %s A %s (ttl=%u)\n", name, ip, ttl);
    }
    /* AAAA record */
    else if (type == 28 && rdlen == 16) {
        char ip6[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, payload + off, ip6, sizeof(ip6));
        printf("      | DNS Answer: %s AAAA %s (ttl=%u)\n", name, ip6, ttl);
    }
    else {
        printf("      | DNS Answer: %s type=%u rdlen=%u (skipped)\n",
               name, type, rdlen);
    }

    off += rdlen;
    }

}

// ---------- Socket setup ----------

static int open_raw_socket(void) {
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0) perror("Socket Error");
    return s;
}

static int bind_to_interface(int raw_socket, const char *iface) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(raw_socket, SIOCGIFINDEX, &ifr) < 0) {
        perror("Error getting interface index");
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_ifindex  = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);

    if (bind(raw_socket, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("Bind to interface failed");
        return -1;
    }

    printf("Sniffer bound to %s (index %d)\n", iface, ifr.ifr_ifindex);
    return 0;
}

// ---------- Packet parsing / dispatch ----------

static void handle_tcp_common(const unsigned char *buffer,
                              int packet_size,
                              int l3_offset,
                              int l3_header_len,
                              int is_ipv6_fixed_header) {
    (void)is_ipv6_fixed_header; // currently unused, kept for future extension headers support

    int tcp_offset = l3_offset + l3_header_len;

    if (packet_size < tcp_offset + (int)sizeof(struct tcphdr)) return;

    const struct tcphdr *tcp = (const struct tcphdr *)(buffer + tcp_offset);
    unsigned int tcp_header_len = tcp->doff * 4;

    printf("    | [TCP] Port: %d -> %d\n", ntohs(tcp->source), ntohs(tcp->dest));

    int src_port = ntohs(tcp->source);
    int dst_port = ntohs(tcp->dest);

    if (src_port == HTTP_PORT || dst_port == HTTP_PORT) {
        printf("    |-- [!] Unencrypted HTTP traffic detected\n");

        int headers_size = tcp_offset + (int)tcp_header_len;
        const unsigned char *payload = NULL;
        int payload_size = 0;

        if (compute_payload(buffer, packet_size, headers_size, &payload, &payload_size) == 0) {
            printf("Total Headers Size: %d bytes\n", headers_size);
            printf("Payload Length: %d bytes\n", payload_size);
            printf("Payload begins at memory address: %p\n", (void *)payload);

            print_payload_ascii(payload, payload_size);
        }
    }
}

static void handle_udp_ipv4(const unsigned char *buffer, int packet_size, int l3_offset, int ip_header_len) {
    int udp_offset = l3_offset + ip_header_len;
    if (packet_size < udp_offset + (int)sizeof(struct udphdr)) return;

    const struct udphdr *udp = (const struct udphdr *)(buffer + udp_offset);

    int src_port = ntohs(udp->source);
    int dst_port = ntohs(udp->dest);

    printf("    | [UDP] Port: %d -> %d\n", src_port, dst_port);

    int headers_size = udp_offset + (int)sizeof(struct udphdr);
    if (packet_size < headers_size) return;

    const unsigned char *payload = buffer + headers_size;
    int payload_len = packet_size - headers_size;

    if (src_port == DNS_PORT || dst_port == DNS_PORT) {
        printf("    |-- [DNS] traffic detected\n");
        handle_dns_payload(payload, payload_len);
    }
}

static void handle_udp_ipv6(const unsigned char *buffer, int packet_size, int l3_offset) {
    // NOTE: ignores IPv6 extension headers for now
    int udp_offset = l3_offset + 40;
    if (packet_size < udp_offset + (int)sizeof(struct udphdr)) return;

    const struct udphdr *udp = (const struct udphdr *)(buffer + udp_offset);

    int src_port = ntohs(udp->source);
    int dst_port = ntohs(udp->dest);

    printf("    | [UDP via IPv6] Port: %d -> %d\n", src_port, dst_port);

    int headers_size = udp_offset + (int)sizeof(struct udphdr);
    if (packet_size < headers_size) return;

    const unsigned char *payload = buffer + headers_size;
    int payload_len = packet_size - headers_size;

    if (src_port == DNS_PORT || dst_port == DNS_PORT) {
        printf("    |-- [DNS] traffic detected\n");
        handle_dns_payload(payload, payload_len);
    }
}

static void handle_ipv4(const unsigned char *buffer, int packet_size, int l3_offset) {
    if (packet_size < l3_offset + (int)sizeof(struct iphdr)) return;

    const struct iphdr *ip = (const struct iphdr *)(buffer + l3_offset);

    int ip_header_len = ip->ihl * 4;
    if (ip_header_len < (int)sizeof(struct iphdr)) return;
    if (packet_size < l3_offset + ip_header_len) return;

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    struct in_addr src_addr = {.s_addr = ip->saddr};
    struct in_addr dst_addr = {.s_addr = ip->daddr};

    inet_ntop(AF_INET, &src_addr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &dst_addr, dst_ip, sizeof(dst_ip));

    printf("   |-IP Header: %s -> %s\n", src_ip, dst_ip);
    printf("   |-Protocol: %u\n", (unsigned int)ip->protocol);

    if (ip->protocol == IPPROTO_TCP_NUM) {
        handle_tcp_common(buffer, packet_size, l3_offset, ip_header_len, 0);
    } else if (ip->protocol == IPPROTO_UDP) {
        handle_udp_ipv4(buffer, packet_size, l3_offset, ip_header_len);
    }
}

static void handle_ipv6(const unsigned char *buffer, int packet_size, int l3_offset) {
    if (packet_size < l3_offset + (int)sizeof(struct ip6_hdr)) return;

    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)(buffer + l3_offset);

    char src_str[INET6_ADDRSTRLEN];
    char dst_str[INET6_ADDRSTRLEN];

    inet_ntop(AF_INET6, &ip6->ip6_src, src_str, sizeof(src_str));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst_str, sizeof(dst_str));

    printf("   |-IPv6 Header: %s -> %s\n", src_str, dst_str);

    if (ip6->ip6_nxt == IPPROTO_TCP_NUM) {
        handle_tcp_common(buffer, packet_size, l3_offset, 40, 1);
    } else if (ip6->ip6_nxt == IPPROTO_UDP) {
        handle_udp_ipv6(buffer, packet_size, l3_offset);
    }
}

static void handle_ethernet_frame(const unsigned char *buffer, int packet_size) {
    if (packet_size < (int)sizeof(struct ethhdr)) {
        fprintf(stderr, "Buffer too small for an Ethernet header\n");
        return;
    }

    const struct ethhdr *eth = (const struct ethhdr *)buffer;
    int ether_type = ntohs(eth->h_proto);

    if (ether_type == ETHERTYPE_IPV4) {
        print_mac("Dest Ethernet Address:", eth->h_dest);
        print_mac("Source Ethernet Address:", eth->h_source);

        int l3_offset = (int)sizeof(struct ethhdr);
        handle_ipv4(buffer, packet_size, l3_offset);

    } else if (ether_type == ETHERTYPE_IPV6) {
        int l3_offset = (int)sizeof(struct ethhdr);
        handle_ipv6(buffer, packet_size, l3_offset);
    }
}

static void capture_loop(int raw_socket) {
    unsigned char *buffer = (unsigned char *)malloc(BUF_SIZE);
    if (!buffer) {
        perror("malloc");
        return;
    }

    printf("Sniffer initialized. Waiting for packets...\n");

    while (1) {
        int packet_size = recvfrom(raw_socket, buffer, BUF_SIZE, 0, NULL, NULL);
        if (packet_size < 0) {
            perror("Recv Error");
            break;
        }

        handle_ethernet_frame(buffer, packet_size);
    }

    free(buffer);
}

// ---------- main ----------

int main(void) {
    const char *iface = "wlan0"; // change as needed

    int raw_socket = open_raw_socket();
    if (raw_socket < 0) return 1;

    if (bind_to_interface(raw_socket, iface) < 0) {
        close(raw_socket);
        return 1;
    }

    capture_loop(raw_socket);

    close(raw_socket);
    return 0;
}
