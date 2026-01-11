#include "sniffer.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static int starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

// Copies up to a line ending (\r\n or \n) into out
static int copy_line(const uint8_t *buf, int len, int start, char *out, int out_len, int *next_pos) {
    int i = start;
    int oi = 0;

    while (i < len && oi < out_len - 1) {
        char c = (char)buf[i];
        if (c == '\n') { i++; break; }
        if (c == '\r') {
            if (i + 1 < len && buf[i + 1] == '\n') i += 2;
            else i++;
            break;
        }
        out[oi++] = c;
        i++;
    }
    out[oi] = '\0';
    *next_pos = i;
    return oi > 0 ? 0 : -1;
}

static void trim(char *s) {
    // right trim
    int n = (int)strlen(s);
    while (n > 0 && isspace((unsigned char)s[n-1])) s[--n] = 0;
}

void http_dissect(const PacketView *pv, const Config *cfg) {
    (void)cfg;

    if (!pv->payload || pv->payload_len <= 0) return;

    // Only try if payload looks like ASCII HTTP
    const uint8_t *b = pv->payload;
    int n = pv->payload_len;

    char line[512];
    int pos = 0;
    int next = 0;

    if (copy_line(b, n, pos, line, sizeof(line), &next) != 0) return;
    trim(line);

    // Detect request vs response
    int is_response = starts_with(line, "HTTP/");
    int is_request =
        starts_with(line, "GET ")  || starts_with(line, "POST ") ||
        starts_with(line, "HEAD ") || starts_with(line, "PUT ")  ||
        starts_with(line, "DELETE ")|| starts_with(line, "OPTIONS ") ||
        starts_with(line, "PATCH ");

    if (!is_response && !is_request) return;

    if (is_response) {
        printf("  HTTP RESP: %s\n", line);
    } else {
        printf("  HTTP REQ:  %s\n", line);
    }

    // Scan headers for Host (cap scan to first ~8KB)
    int scan_limit = n < 8192 ? n : 8192;
    pos = next;

    for (int header_lines = 0; header_lines < 50 && pos < scan_limit; header_lines++) {
        if (copy_line(b, scan_limit, pos, line, sizeof(line), &next) != 0) break;
        trim(line);
        pos = next;

        if (line[0] == '\0') break; // end of headers

        if (strncasecmp(line, "Host:", 5) == 0) {
            const char *host = line + 5;
            while (*host && isspace((unsigned char)*host)) host++;
            printf("    Host: %s\n", host);
            break;
        }
    }
}