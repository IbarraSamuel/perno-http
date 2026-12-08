/* C picohttpparser benchmark driver (linked against upstream picohttpparser.c at bench time). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "picohttpparser.h"

static const char SHORT_GET_REQ[] =
    "GET /hello/world?id=42 HTTP/1.1\r\n"
    "Host: api.example.com\r\n"
    "User-Agent: perno-bench/1.0\r\n"
    "Accept: application/json\r\n"
    "\r\n";

static const char FULL_GET_REQ[] =
    "GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n"
    "Host: www.kittyhell.com\r\n"
    "User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n"
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
    "Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\n"
    "Accept-Encoding: gzip,deflate\r\n"
    "Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\n"
    "Keep-Alive: 115\r\n"
    "Connection: keep-alive\r\n"
    "Cookie: wp_test_cookie=WP+Cookie+check; session_id=0123456789abcdef0123456789abcdef\r\n"
    "\r\n";

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static volatile int sink = 0;

static void bench_one(const char *label, const char *payload, size_t plen, int warmup, int iters) {
    const char *method, *path;
    size_t method_len, path_len, num_headers;
    int minor_version;
    struct phr_header headers[32];

    for (int i = 0; i < warmup; i++) {
        num_headers = 32;
        int rc = phr_parse_request(payload, plen, &method, &method_len, &path, &path_len,
                                   &minor_version, headers, &num_headers, 0);
        sink += rc;
    }

    uint64_t t0 = now_ns();
    for (int i = 0; i < iters; i++) {
        num_headers = 32;
        int rc = phr_parse_request(payload, plen, &method, &method_len, &path, &path_len,
                                   &minor_version, headers, &num_headers, 0);
        sink += rc;
    }
    uint64_t t1 = now_ns();

    double elapsed = (double)(t1 - t0) / 1e9;
    double total_bytes = (double)plen * (double)iters;
    double gbps = total_bytes / (elapsed * 1e9);
    double mrps = ((double)iters / elapsed) / 1e6;
    double ns_per_req = (double)(t1 - t0) / (double)iters;
    printf("PARSER_BENCH %s bytes=%zu iters=%d elapsed_s=%.6f ns_per_req=%.2f m_reqs_s=%.4f gbps=%.4f\n",
           label, plen, iters, elapsed, ns_per_req, mrps, gbps);
}

static void bench_pipelined_16(int warmup, int iters) {
    size_t slen = sizeof(SHORT_GET_REQ) - 1;
    size_t blen = slen * 16;
    char *batch = (char *)malloc(blen + 1);
    for (int k = 0; k < 16; k++) {
        memcpy(batch + k * slen, SHORT_GET_REQ, slen);
    }

    const char *method, *path;
    size_t method_len, path_len, num_headers;
    int minor_version;
    struct phr_header headers[16];

    for (int i = 0; i < warmup; i++) {
        const char *p = batch;
        size_t rem = blen;
        for (int k = 0; k < 16; k++) {
            num_headers = 16;
            int rc = phr_parse_request(p, rem, &method, &method_len, &path, &path_len,
                                       &minor_version, headers, &num_headers, 0);
            if (rc > 0) { p += rc; rem -= (size_t)rc; }
            sink += rc;
        }
    }

    uint64_t t0 = now_ns();
    for (int i = 0; i < iters; i++) {
        const char *p = batch;
        size_t rem = blen;
        for (int k = 0; k < 16; k++) {
            num_headers = 16;
            int rc = phr_parse_request(p, rem, &method, &method_len, &path, &path_len,
                                       &minor_version, headers, &num_headers, 0);
            if (rc > 0) { p += rc; rem -= (size_t)rc; }
            sink += rc;
        }
    }
    uint64_t t1 = now_ns();

    double elapsed = (double)(t1 - t0) / 1e9;
    double total_bytes = (double)blen * (double)iters;
    double gbps = total_bytes / (elapsed * 1e9);
    double mrps = ((double)iters / elapsed) / 1e6;
    double ns_per_req = (double)(t1 - t0) / (double)iters;
    printf("PARSER_BENCH picohttpparser_pipelined_16x bytes=%zu iters=%d elapsed_s=%.6f ns_per_req=%.2f m_reqs_s=%.4f gbps=%.4f\n",
           blen, iters, elapsed, ns_per_req, mrps, gbps);
    free(batch);
}

int main(void) {
    bench_one("picohttpparser_short_get", SHORT_GET_REQ, sizeof(SHORT_GET_REQ) - 1, 10000, 1000000);
    bench_one("picohttpparser_full_10hdr_get", FULL_GET_REQ, sizeof(FULL_GET_REQ) - 1, 10000, 500000);
    bench_pipelined_16(2000, 100000);
    return 0;
}
