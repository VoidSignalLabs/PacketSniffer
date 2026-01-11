#pragma once
#include "sniffer.h"

int parse_ethernet(PacketView *pv);
int parse_ipv4(PacketView *pv);
int parse_ipv6(PacketView *pv);
int parse_tcp(PacketView *pv);
int parse_udp(PacketView *pv);