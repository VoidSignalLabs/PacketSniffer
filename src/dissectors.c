#include "dissectors.h"
#include "sniffer.h"
#include <stddef.h>

// forward declarations
void dns_dissect(const PacketView *pv, const Config *cfg);
void http_dissect(const PacketView *pv, const Config *cfg);
void https_dissect(const PacketView*pv, const Config *cfg);

static AppDissector g_ds[] = {
    { IPPROTO_UDP, 53, "DNS",  dns_dissect },
    { IPPROTO_TCP, 80, "HTTP", http_dissect },
    {IPPROTO_TCP, 443, "HTTPS", https_dissect},
};

const AppDissector* dissector_find(const PacketView *pv) {
    for (unsigned i = 0; i < sizeof(g_ds)/sizeof(g_ds[0]); i++) {
        if (pv->ip_proto != g_ds[i].ip_proto) continue;
        if (pv->src_port == g_ds[i].port || pv->dst_port == g_ds[i].port)
            return &g_ds[i];
    }
    return NULL;
}


void run_app_dissector(const PacketView *pv, const Config *cfg) {
    const AppDissector *d = dissector_find(pv);
    if (d && d->fn) d->fn(pv, cfg);
}