#include "sniffer.h"
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define BUF_SIZE 65536

static int open_raw_socket(void) {
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0) perror("socket(AF_PACKET)");
    return s;
}

static int bind_to_interface(int raw_socket, const char *iface) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(raw_socket, SIOCGIFINDEX, &ifr) < 0) {
        perror("ioctl(SIOCGIFINDEX)");
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);

    if (bind(raw_socket, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(AF_PACKET)");
        return -1;
    }

    printf("Sniffer bound to %s (index %d)\n", iface, ifr.ifr_ifindex);
    return 0;
}

int capture_loop_rawsock(const Config *cfg) {
    int s = open_raw_socket();
    if (s < 0) return 1;

    if (bind_to_interface(s, cfg->iface) < 0) {
        close(s);
        return 1;
    }

    uint8_t *buf = (uint8_t*)malloc(BUF_SIZE);
    if (!buf) {
        perror("malloc");
        close(s);
        return 1;
    }

    printf("Capture started. Default output: summary.\n");

    while (1) {
        int n = recvfrom(s, buf, BUF_SIZE, 0, NULL, NULL);
        if (n < 0) {
            perror("recvfrom");
            break;
        }

        PacketView pv;
        memset(&pv, 0, sizeof(pv));
        pv.buf = buf;
        pv.len = n;

        if (decode_packet(&pv) != 0) continue;
        if (!packet_matches_filter(&pv, &cfg->filter)) continue;

        if (cfg->out.summary) {
            print_summary_line(&pv);
        }

        if (cfg->out.detail) {
            run_app_dissector(&pv, cfg);
        }

    }

    free(buf);
    close(s);
    return 0;
}