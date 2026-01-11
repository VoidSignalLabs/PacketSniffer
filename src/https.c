#include "sniffer.h"
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <string.h>

static inline int read_u24(const uint8_t *p) {
    return (p[0] << 16) | (p[1] << 8) | p[2];
}

void tls_parse_hello_for_sni(const uint8_t *body, int handshake_len) {
    int i = 0;

    if (i + 2 > handshake_len) return;
    uint16_t legacy_version = (body[i] << 8) | body[i+1];
    (void)legacy_version;
    i += 2;

    if (i + 32 > handshake_len) return;
    i += 32;

    if (i + 1 > handshake_len) return;
    uint8_t sid_len = body[i++];
    if (i + sid_len > handshake_len) return;
    i += sid_len;

    // ---- cipher suites ----
    if (i + 2 > handshake_len) return;
    uint16_t cs_len = (body[i] << 8) | body[i+1];
    i += 2;
    if (i + cs_len > handshake_len) return;
    i += cs_len;

    // compression methods
    if (i + 1 > handshake_len) return;
    uint8_t comp_len = body[i++];
    if (i + comp_len > handshake_len) return;
    i += comp_len;

    // extensions
    if (i + 2 > handshake_len) return;
    uint16_t ext_total_len = (body[i] << 8) | body[i+1];
    i += 2;
    if (i + ext_total_len > handshake_len) return;

    int ext_end = i + ext_total_len;
    while (i + 4 <= ext_end) {
        uint16_t ext_type = (body[i] << 8) | body[i+1];
        uint16_t ext_len  = (body[i+2] << 8) | body[i+3];
        i += 4;

        if (i + ext_len > ext_end) return;

        if (ext_type == 0x0000) { // server_name
            const uint8_t *ext = body + i; // extension_data
            int extn = ext_len;

            int j = 0;

            // server_name_list length
            if (j + 2 > extn) return;
            uint16_t list_len = (ext[j] << 8) | ext[j+1];
            j += 2;

            if (j + list_len > extn) return;
            int list_end = j + list_len;

            // walk ServerName entries
            while (j + 3 <= list_end) {
                uint8_t name_type = ext[j];
                uint16_t name_len = (ext[j+1] << 8) | ext[j+2];
                j += 3;

                if (j + name_len > list_end) return;

                if (name_type == 0) { // host_name
                    char host[256];
                    int copy_len = (name_len < (sizeof(host) - 1)) ? name_len : (int)(sizeof(host) - 1);

                    memcpy(host, ext + j, (size_t)copy_len);
                    host[copy_len] = '\0';

                    printf("  TLS SNI: %s\n", host);
                    return; // stop after first SNI
                }

                j += name_len;
            }
        }

        i += ext_len;
    }
}


void tls_parse_handshake_record(const uint8_t *record, int record_len) {
    int offset = 0;

    while(offset + 4 <= record_len) {
        uint8_t hs_type = record[offset];
        int hs_len = read_u24(record + offset + 1);
        if (hs_len < 0 || hs_len > (1 << 20)) return;
        offset +=4;

        if (offset + hs_len > record_len) return;

        const uint8_t *hs_body = record + offset;
        printf("  TLS handshake msg type=0x%02x len=%d\n", hs_type, hs_len);
        switch (hs_type) {
            case 0x01:
                tls_parse_hello_for_sni(hs_body, hs_len);
                break;
            case 0x02:
                //optional
                break;
            default:
                break;
        
        }

        offset += hs_len;
    }
}

void https_dissect(const PacketView *pv, const Config *cfg) {
    (void)cfg;

    if (!pv->payload || pv->payload_len <=0) return;
    // Only parse outbound client -> server traffic (where ClientHello lives)
    if (pv->dst_port != 443) return;


    const uint8_t *b = pv->payload;
    int n = pv->payload_len;

    if (n < 5) return;

    int pos = 0;
    while (pos + 5 <= n) {
        uint8_t ct = b[pos + 0];
        uint16_t ver = (b[pos + 1] << 8) | b[pos + 2];
        uint16_t rlen = (b[pos + 3] << 8) | b[pos + 4];

        // sanity
        if (ver < 0x0300 || ver > 0x0304) break;
        if (pos + 5 + rlen > n) {
            printf("TLS record split: ct=0x%02x ver=0x%04x rlen=%u available=%d\n",
                ct, ver, rlen, n - pos - 5);
            break;
        }
        if (pos + 5 + rlen > n) break; // incomplete record in this TCP segment

        const uint8_t *rec = b + pos + 5;

        if (ct == 0x16) {
            printf("Parsing handshake\n");
            tls_parse_handshake_record(rec, (int)rlen);
        } else if (ct == 0x17) {
            // appdata
        }

        pos += 5 + rlen;
    }


}

