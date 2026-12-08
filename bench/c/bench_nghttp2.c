/* Minimal C libnghttp2 + OpenSSL 3.x / h2c HTTP/2 benchmark server (`clang -O3`). */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const char HELLO_BODY[] = "Hello, World!";

typedef struct {
    int fd;
    SSL *ssl;
    nghttp2_session *session;
    int closed;
} h2_conn_t;

static void format_imf_date(char *buf, size_t sz) {
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(buf, sz, "%a, %d %b %Y %H:%M:%S GMT", &tm);
}

static ssize_t send_cb(nghttp2_session *session, const uint8_t *data,
                       size_t length, int flags, void *user_data) {
    (void)session;
    (void)flags;
    h2_conn_t *c = (h2_conn_t *)user_data;
    ssize_t rv;
    if (c->ssl) {
        rv = SSL_write(c->ssl, data, (int)length);
        if (rv <= 0) {
            int err = SSL_get_error(c->ssl, (int)rv);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                return NGHTTP2_ERR_WOULDBLOCK;
            }
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return rv;
    }
    rv = send(c->fd, data, length, 0);
    if (rv < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return NGHTTP2_ERR_WOULDBLOCK;
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return rv;
}

static ssize_t data_source_read_cb(nghttp2_session *session, int32_t stream_id,
                                   uint8_t *buf, size_t length,
                                   uint32_t *data_flags,
                                   nghttp2_data_source *source, void *user_data) {
    (void)session;
    (void)stream_id;
    (void)source;
    (void)user_data;
    size_t n = sizeof(HELLO_BODY) - 1;
    if (n > length) n = length;
    memcpy(buf, HELLO_BODY, n);
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (ssize_t)n;
}

static int on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame,
                            void *user_data) {
    (void)user_data;
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        char date_buf[40];
        format_imf_date(date_buf, sizeof(date_buf));
        nghttp2_nv nva[] = {
            {(uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *)"date", (uint8_t *)date_buf, 4, strlen(date_buf), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *)"content-length", (uint8_t *)"13", 14, 2, NGHTTP2_NV_FLAG_NONE},
        };
        nghttp2_data_provider prd;
        prd.source.ptr = NULL;
        prd.read_callback = data_source_read_cb;
        nghttp2_submit_response(session, frame->hd.stream_id, nva, 3, &prd);
    }
    return 0;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    unsigned int i = 0;
    while (i < inlen) {
        uint8_t l = in[i];
        if (i + 1 + l <= inlen && l == 2 && memcmp(in + i + 1, "h2", 2) == 0) {
            *out = in + i + 1;
            *outlen = 2;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + l;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

typedef struct {
    int fd;
    SSL_CTX *ctx;
} conn_arg_t;

static void *conn_thread(void *p) {
    conn_arg_t *arg = (conn_arg_t *)p;
    int fd = arg->fd;
    SSL_CTX *ctx = arg->ctx;
    free(arg);

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    SSL *ssl = NULL;
    if (ctx) {
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) <= 0) {
            SSL_free(ssl);
            close(fd);
            return NULL;
        }
    }

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    h2_conn_t c = {fd, ssl, NULL, 0};
    nghttp2_session_callbacks *cbs;
    nghttp2_session_callbacks_new(&cbs);
    nghttp2_session_callbacks_set_send_callback(cbs, send_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, on_frame_recv_cb);
    nghttp2_session_server_new(&c.session, cbs, &c);
    nghttp2_session_callbacks_del(cbs);

    nghttp2_settings_entry iv[1] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 128}};
    nghttp2_submit_settings(c.session, NGHTTP2_FLAG_NONE, iv, 1);
    nghttp2_session_send(c.session);

    uint8_t buf[32768];
    while (!c.closed) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN | (nghttp2_session_want_write(c.session) ? POLLOUT : 0);
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) break;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;

        if (pfd.revents & POLLIN) {
            for (;;) {
                ssize_t n = ssl ? SSL_read(ssl, buf, sizeof(buf)) : recv(fd, buf, sizeof(buf), 0);
                if (n > 0) {
                    ssize_t rv = nghttp2_session_mem_recv(c.session, buf, (size_t)n);
                    if (rv < 0) { c.closed = 1; break; }
                } else if (n == 0) {
                    c.closed = 1;
                    break;
                } else {
                    if (ssl) {
                        int err = SSL_get_error(ssl, (int)n);
                        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    c.closed = 1;
                    break;
                }
            }
        }
        if (!c.closed && nghttp2_session_want_write(c.session)) {
            if (nghttp2_session_send(c.session) != 0) c.closed = 1;
        }
    }

    nghttp2_session_del(c.session);
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    int port = 0;
    const char *cert = NULL;
    const char *key = NULL;
    const char *ready_file = NULL;
    int use_tls = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) cert = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key = argv[++i];
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) ready_file = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "server-h2-tls") == 0) use_tls = 1;
        }
    }

    SSL_CTX *ctx = NULL;
    if (use_tls) {
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");
        SSL_CTX_use_certificate_chain_file(ctx, cert);
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM);
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        perror("bind");
        return 1;
    }
    socklen_t slen = sizeof(sin);
    getsockname(lfd, (struct sockaddr *)&sin, &slen);
    int actual_port = ntohs(sin.sin_port);
    listen(lfd, 4096);

    if (ready_file) {
        FILE *fp = fopen(ready_file, "w");
        if (fp) { fprintf(fp, "%d", actual_port); fclose(fp); }
    }
    printf("READY %d\n", actual_port);
    fflush(stdout);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        conn_arg_t *arg = (conn_arg_t *)malloc(sizeof(conn_arg_t));
        arg->fd = cfd;
        arg->ctx = ctx;
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&tid, &attr, conn_thread, arg);
        pthread_attr_destroy(&attr);
    }
    return 0;
}
