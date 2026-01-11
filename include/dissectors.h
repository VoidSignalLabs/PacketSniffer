#pragma once
#include "sniffer.h"

typedef void (*dissector_fn)(const PacketView *pv, const Config *cfg);

typedef struct AppDissector {
    int ip_proto;     // IPPROTO_TCP or IPPROTO_UDP
    int port;         // match src or dst
    const char *name;
    dissector_fn fn;
} AppDissector;

const AppDissector* dissector_find(const PacketView *pv);