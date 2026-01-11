#include "sniffer.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *prog) {
    printf("Usage: sudo %s -i <iface> [options]\n", prog);
    printf("Options:\n");
    printf("  -i, --iface <name>     Interface (e.g. wlan0)\n");
    printf("      --tcp              Only TCP\n");
    printf("      --udp              Only UDP\n");
    printf("      --ipv4             Only IPv4\n");
    printf("      --ipv6             Only IPv6\n");
    printf("      --port <n>          Match src or dst port\n");
    printf("      --sport <n>         Match source port\n");
    printf("      --dport <n>         Match destination port\n");
    printf("      --host <ip>         Match either src or dst host (v4 or v6)\n");
    printf("      --summary           One line per packet (default)\n");
    printf("      --timestamps        Prepend timestamp\n");
    printf("      --detail            Print protocol details (runs dissectors)\n");
    printf("  -h, --help              Show this help\n");
}

int main(int argc, char **argv) {
    Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.out.summary = 1;

    static struct option long_opts[] = {
        {"iface", required_argument, 0, 'i'},
        {"tcp", no_argument, 0, 1001},
        {"udp", no_argument, 0, 1002},
        {"ipv4", no_argument, 0, 1003},
        {"ipv6", no_argument, 0, 1004},
        {"port", required_argument, 0, 1005},
        {"sport", required_argument, 0, 1006},
        {"dport", required_argument, 0, 1007},
        {"host", required_argument, 0, 1008},
        {"summary", no_argument, 0, 1009},
        {"timestamps", no_argument, 0, 1010},
        {"detail", no_argument, 0, 1011},
        {"help", no_argument, 0, 'h'},
        {0,0,0,0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i':
                cfg.iface = optarg;
                break;
            case 1001:
                cfg.filter.enabled = 1;
                cfg.filter.only_tcp = 1;
                break;
            case 1002:
                cfg.filter.enabled = 1;
                cfg.filter.only_udp = 1;
                break;
            case 1003:
                cfg.filter.enabled = 1;
                cfg.filter.only_ipv4 = 1;
                break;
            case 1004:
                cfg.filter.enabled = 1;
                cfg.filter.only_ipv6 = 1;
                break;
            case 1005:
                cfg.filter.enabled = 1;
                cfg.filter.port_enabled = 1;
                cfg.filter.port = atoi(optarg);
                break;
            case 1006:
                cfg.filter.enabled = 1;
                cfg.filter.sport_enabled = 1;
                cfg.filter.sport = atoi(optarg);
                break;
            case 1007:
                cfg.filter.enabled = 1;
                cfg.filter.dport_enabled = 1;
                cfg.filter.dport = atoi(optarg);
                break;
            case 1008:
                cfg.filter.enabled = 1;
                cfg.filter.host_enabled = 1;
                if (parse_ip_to_in6(optarg, &cfg.filter.host_ip6) != 0) {
                    fprintf(stderr, "Invalid --host IP: %s\n", optarg);
                    return 2;
                }
                break;
            case 1009:
                cfg.out.summary = 1;
                break;
            case 1010:
                cfg.out.timestamps = 1;
                break;
            case 1011:
                cfg.out.detail = 1;
                break;
            case 'h':
            default:
                usage(argv[0]);
                return (opt == 'h') ? 0 : 2;
        }
    }


    if (!cfg.iface) {
        usage(argv[0]);
        return 2;
    }

    return capture_loop_rawsock(&cfg);
}