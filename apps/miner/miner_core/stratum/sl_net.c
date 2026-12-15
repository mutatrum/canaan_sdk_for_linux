// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2026, Canaan Creative Co., Ltd.
 *
 * For the licensing terms, see the LICENSE file (MIT License).
 *
 * NO WARRANTY. The Software is provided "AS IS", without warranty of any kind, express or
 * implied, including but not limited to the warranties of merchantability, fitness for a
 * particular purpose and non-infringement. In no event shall the authors or copyright
 * holders be liable for any claim, damages or other liability arising from, out of or in
 * connection with the Software or the use or other dealings in the Software.
 */

#include "sl_net.h"
#include "osif.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int             fd;
    SSL_CTX        *ssl_ctx;
    SSL            *ssl;
    pthread_mutex_t tx_lock;
} sl_tcp_io;

static sl_trace_fn g_sl_trace;

void sl_set_trace(sl_trace_fn fn)
{
    g_sl_trace = fn;
}

void sl_trace_frame(int tx, size_t wire_bytes)
{
    if (g_sl_trace)
        g_sl_trace(tx, wire_bytes);
}

int sl_session_established(const sl_client *c)
{
    return c && c->state >= SL_REGISTERED;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void copy_slice_str(char *dst, size_t cap, sl_slice s)
{
    if (!dst || cap == 0)
        return;
    if (!s.ptr || s.len == 0) {
        dst[0] = '\0';
        return;
    }
    size_t n = s.len < cap - 1u ? s.len : cap - 1u;
    memcpy(dst, s.ptr, n);
    dst[n] = '\0';
}

int sl_session_run(sl_client *c, sl_transport *t, const char *user_identity,
        const char *user_agent, uint64_t nominal_hash_rate, sl_on_event on_event, void *ctx)
{
    if (!c || !t || !t->send_frame || !t->recv_frame)
        return STRATUM_END_ERROR;

    uint8_t reg_buf[512];
    int     reg_len = sl_encode_register_req(reg_buf, sizeof reg_buf, user_identity, user_agent,
                nominal_hash_rate);
    if (reg_len < 0)
        return STRATUM_END_SEND;
    sl_trace_frame(1, (size_t)reg_len);
    if (t->send_frame(t->io, reg_buf, (size_t)reg_len) != 0)
        return STRATUM_END_SEND;

    uint8_t *rx = malloc(SL_RX_BUF_CAP);
    if (!rx)
        return STRATUM_END_ERROR;

    int      rc      = STRATUM_END_EOF;
    uint64_t idle_at = mono_ms() + STRATUM_RECV_TIMEOUT_S * 1000u;

    for (;;) {
        size_t payload_len = 0;
        int    n           = t->recv_frame(t->io, rx, SL_RX_BUF_CAP, &payload_len);
        if (n == 0) {
            rc = STRATUM_END_EOF;
            break;
        }
        if (n < 0) {
            rc = (n == -2) ? STRATUM_END_TIMEOUT : STRATUM_END_ERROR;
            break;
        }
        sl_trace_frame(0, payload_len);

        sl_msg msg;
        int    dr = sl_decode_frame(rx, payload_len, &msg);
        if (dr == SL_DECODE_UNKNOWN_TAG) {
            /* BIP Section 1.2: clients MUST ignore unknown union tags. */
            if (mono_ms() >= idle_at) {
                rc = STRATUM_END_TIMEOUT;
                break;
            }
            continue;
        }
        if (dr != SL_DECODE_OK) {
            sl_event ev = { .type = SL_EV_ERROR };
            if (on_event && on_event(ctx, c, &ev)) {
                rc = STRATUM_END_STOPPED;
                break;
            }
            if (!sl_session_established(c)) {
                rc = STRATUM_END_REFUSED;
                break;
            }
            if (mono_ms() >= idle_at) {
                rc = STRATUM_END_TIMEOUT;
                break;
            }
            continue;
        }

        idle_at = mono_ms() + STRATUM_RECV_TIMEOUT_S * 1000u;

        sl_event ev;
        memset(&ev, 0, sizeof ev);

        switch (msg.tag) {
        case SL_TAG_REGISTER_RESP: {
            const sl_register_resp *r = &msg.u.reg_resp;
            if (c->state != SL_INIT) {
                ev.type = SL_EV_ERROR;
                break;
            }
            if (r->status != SL_REG_ACCEPTED || r->session_extranonce.len == 0 ||
                    r->session_extranonce.len > SL_MAX_SESSION_EXTRANONCE) {
                ev.type       = SL_EV_REGISTER_REFUSED;
                ev.reg_status = r->status;
                copy_slice_str(ev.reason, sizeof ev.reason, r->reject_reason);
                if (on_event)
                    on_event(ctx, c, &ev);
                rc = STRATUM_END_REFUSED;
                goto done;
            }
            c->state                  = SL_REGISTERED;
            c->network_magic          = r->network_magic;
            c->session_extranonce_len = (uint8_t)r->session_extranonce.len;
            memcpy(c->session_extranonce, r->session_extranonce.ptr, r->session_extranonce.len);
            copy_slice_str(c->server_identity, sizeof c->server_identity, r->server_identity);
            copy_slice_str(c->server_agent, sizeof c->server_agent, r->server_agent);
            ev.type = SL_EV_REGISTERED;
            break;
        }
        case SL_TAG_SET_TARGET: {
            if (c->state < SL_REGISTERED) {
                rc = STRATUM_END_REFUSED;
                goto done;
            }
            c->target_id = msg.u.set_target.target_id;
            memcpy(c->target_le, msg.u.set_target.target_le, 32u);
            sl_target_le_to_be(c->target_le, c->target_be);
            c->has_target = 1;
            double d      = sl_target_to_diff(c->target_le);
            if (d > 0.0)
                c->difficulty = d;
            ev.type = SL_EV_SET_TARGET;
            break;
        }
        case SL_TAG_MINING_JOB: {
            if (c->state < SL_REGISTERED) {
                rc = STRATUM_END_REFUSED;
                goto done;
            }
            /* BIP Section 2.1: if nominalHashRate > 0, wait for SetTarget before hashing. */
            if (nominal_hash_rate > 0u && !c->has_target) {
                ev.type = SL_EV_ERROR;
                break;
            }
            if (sl_validate_job(&msg.u.job) != 0) {
                ev.type = SL_EV_ERROR;
                break;
            }
            c->state = SL_MINING;
            ev.type  = SL_EV_MINING_JOB;
            ev.job   = &msg.u.job;
            break;
        }
        case SL_TAG_SHARE_RESP: {
            const sl_share_resp *sr = &msg.u.share_resp;
            double               sd = 0.0;
            ev.type                 = SL_EV_SHARE_RESPONSE;
            ev.share_id             = sr->share_id;
            ev.job_id               = sr->job_id;
            ev.share_status         = sr->status;
            ev.block_found          = sr->block_found;
            ev.share_matched        = sl_inflight_match(c, sr->job_id, sr->share_id, &sd);
            ev.share_diff           = sd;
            copy_slice_str(ev.reason, sizeof ev.reason, sr->reason);
            if (sr->status == SL_SHARE_ACCEPTED)
                c->accepted++;
            else if (sr->status == SL_SHARE_STALE)
                c->stale++;
            else
                c->rejected++;
            break;
        }
        default:
            ev.type = SL_EV_ERROR;
            break;
        }

        if (on_event && on_event(ctx, c, &ev)) {
            rc = STRATUM_END_STOPPED;
            break;
        }
        if (mono_ms() >= idle_at) {
            rc = STRATUM_END_TIMEOUT;
            break;
        }
    }

done:
    free(rx);
    return rc;
}

static int sl_tcp_send_frame(void *io_, const uint8_t *frame, size_t len)
{
    sl_tcp_io *io   = io_;
    size_t     sent = 0;
    int        rc   = 0;

    pthread_mutex_lock(&io->tx_lock);
    while (sent < len) {
        if (io->ssl) {
            int w = SSL_write(io->ssl, frame + sent, (int)(len - sent));
            if (w <= 0) {
                int err = SSL_get_error(io->ssl, w);
                if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                    continue;
                rc = -1;
                break;
            }
            sent += (size_t)w;
        } else {
            ssize_t w = send(io->fd, frame + sent, len - sent, MSG_NOSIGNAL);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0) {
                rc = -1;
                break;
            }
            sent += (size_t)w;
        }
    }
    pthread_mutex_unlock(&io->tx_lock);
    return rc;
}

static int read_exact(sl_tcp_io *io, uint8_t *dst, size_t n, uint64_t deadline)
{
    size_t got = 0;
    while (got < n) {
        if (!io->ssl || SSL_pending(io->ssl) == 0) {
            uint64_t now = mono_ms();
            if (now >= deadline)
                return -2;
            struct pollfd pfd = { .fd = io->fd, .events = POLLIN };
            int           pr  = poll(&pfd, 1, (int)(deadline - now));
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (pr == 0)
                return -2;
        }
        if (io->ssl) {
            int r = SSL_read(io->ssl, dst + got, (int)(n - got));
            if (r > 0) {
                got += (size_t)r;
                continue;
            }
            int err = SSL_get_error(io->ssl, r);
            if (err == SSL_ERROR_ZERO_RETURN)
                return (got == 0) ? 0 : -1;
            if (err == SSL_ERROR_WANT_READ)
                continue;
            if (err == SSL_ERROR_SYSCALL && errno == EINTR)
                continue;
            if (err == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK))
                return -2;
            return -1;
        } else {
            ssize_t r = read(io->fd, dst + got, n - got);
            if (r == 0)
                return (got == 0) ? 0 : -1; /* clean EOF only on frame boundary */
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    return -2;
                return -1;
            }
            got += (size_t)r;
        }
    }
    return 1;
}

static int sl_tcp_recv_frame(void *io_, uint8_t *buf, size_t cap, size_t *out_len)
{
    sl_tcp_io *io       = io_;
    uint64_t   deadline = mono_ms() + STRATUM_RECV_TIMEOUT_S * 1000u;
    uint8_t    hdr[8];

    int hr = read_exact(io, hdr, 8u, deadline);
    if (hr <= 0)
        return hr;

    uint32_t num_segs_m1 = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) | ((uint32_t)hdr[2] << 16) |
            ((uint32_t)hdr[3] << 24);
    uint32_t seg0_words = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) | ((uint32_t)hdr[6] << 16) |
            ((uint32_t)hdr[7] << 24);
    /* Fail-closed self-framing per BIP Section 1.1. */
    if (num_segs_m1 != 0u || seg0_words == 0u)
        return -1;
    uint64_t frame_len = 8u + (uint64_t)seg0_words * 8u;
    if (frame_len > SL_MAX_FRAME_SIZE || frame_len > cap)
        return -1;

    memcpy(buf, hdr, 8u);
    int pr = read_exact(io, buf + 8u, (size_t)(frame_len - 8u), deadline);
    if (pr <= 0)
        return (pr == 0) ? -1 : pr;

    if (out_len)
        *out_len = (size_t)frame_len;
    return (int)frame_len;
}

static int connect_bounded(int fd, const struct sockaddr *sa, socklen_t slen, int budget_ms)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
        return -1;

    int rc = connect(fd, sa, slen);
    if (rc < 0 && errno == EINPROGRESS) {
        uint64_t      deadline = mono_ms() + (uint64_t)budget_ms;
        struct pollfd pfd      = { .fd = fd, .events = POLLOUT };
        int           pr;
        for (;;) {
            uint64_t now = mono_ms();
            pr           = poll(&pfd, 1, now >= deadline ? 0 : (int)(deadline - now));
            if (pr < 0 && errno == EINTR)
                continue;
            break;
        }
        if (pr == 0) {
            errno = ETIMEDOUT;
            rc    = -1;
        } else if (pr > 0) {
            int       soerr = 0;
            socklen_t sl    = sizeof soerr;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0)
                rc = -1;
            else if (soerr) {
                errno = soerr;
                rc    = -1;
            } else {
                rc = 0;
            }
        }
    }

    int keep = errno;
    fcntl(fd, F_SETFL, fl);
    errno = keep;
    return rc;
}

static int sl_open_tcp_fd(const char *host, int port, int *out_fd)
{
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%d", port);

    struct addrinfo  hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res   = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return STRATUM_CONNECT_RESOLVE;

    uint64_t deadline = mono_ms() + STRATUM_CONNECT_TOTAL_MS;
    int      fd = -1, cerr = 0, timedout = 0;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        uint64_t now = mono_ms();
        if (now >= deadline) {
            cerr     = ETIMEDOUT;
            timedout = 1;
            break;
        }
        uint64_t left   = deadline - now;
        int      budget = left < STRATUM_CONNECT_ADDR_MS ? (int)left : STRATUM_CONNECT_ADDR_MS;
        fd              = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) {
            cerr = errno;
            continue;
        }
        if (connect_bounded(fd, a->ai_addr, a->ai_addrlen, budget) == 0)
            break;
        cerr     = errno;
        timedout = (cerr == ETIMEDOUT);
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        errno = cerr;
        return timedout ? STRATUM_CONNECT_TIMEOUT : STRATUM_CONNECT_ERR;
    }

    struct timeval rto     = { .tv_sec = STRATUM_RECV_TIMEOUT_S };
    struct timeval sto     = { .tv_sec = STRATUM_SEND_TIMEOUT_S };
    int            ka      = 1;
    int            nodelay = 1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof rto);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sto, sizeof sto);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &ka, sizeof ka);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
#ifdef TCP_KEEPIDLE
    int kidle = 60, kintvl = 10, kcnt = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &kidle, sizeof kidle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &kintvl, sizeof kintvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &kcnt, sizeof kcnt);
#endif
    *out_fd = fd;
    return STRATUM_CONNECT_OK;
}

int sl_tcp_connect(sl_transport *t, const char *host, int port)
{
    int fd = -1;
    int rc = sl_open_tcp_fd(host, port, &fd);
    if (rc != STRATUM_CONNECT_OK)
        return rc;

    sl_tcp_io *io = calloc(1, sizeof *io);
    if (!io) {
        close(fd);
        return STRATUM_CONNECT_ERR;
    }
    io->fd = fd;
    pthread_mutex_init(&io->tx_lock, NULL);
    t->send_frame = sl_tcp_send_frame;
    t->recv_frame = sl_tcp_recv_frame;
    t->io         = io;
    return STRATUM_CONNECT_OK;
}

int sl_tls_connect(sl_transport *t, const char *host, int port, const char *cafile)
{
    int fd = -1;
    int rc = sl_open_tcp_fd(host, port, &fd);
    if (rc != STRATUM_CONNECT_OK)
        return rc;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        close(fd);
        return STRATUM_CONNECT_ERR;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    int ca_ok = (cafile && *cafile) ? SSL_CTX_load_verify_locations(ctx, cafile, NULL) :
                                      SSL_CTX_set_default_verify_paths(ctx);
    if (ca_ok != 1) {
        SSL_CTX_free(ctx);
        close(fd);
        return STRATUM_CONNECT_ERR;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        close(fd);
        return STRATUM_CONNECT_ERR;
    }

    struct in_addr  v4;
    struct in6_addr v6;
    int is_ip = (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1);
    if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            return STRATUM_CONNECT_ERR;
        }
    } else {
        SSL_set_tlsext_host_name(ssl, host);
        if (SSL_set1_host(ssl, host) != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            return STRATUM_CONNECT_ERR;
        }
    }

    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        errno = EPROTO;
        return STRATUM_CONNECT_ERR;
    }

    sl_tcp_io *io = calloc(1, sizeof *io);
    if (!io) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return STRATUM_CONNECT_ERR;
    }
    io->fd      = fd;
    io->ssl_ctx = ctx;
    io->ssl     = ssl;
    pthread_mutex_init(&io->tx_lock, NULL);
    t->send_frame = sl_tcp_send_frame;
    t->recv_frame = sl_tcp_recv_frame;
    t->io         = io;
    return STRATUM_CONNECT_OK;
}

void sl_tcp_close(sl_transport *t)
{
    if (!t || !t->io)
        return;
    sl_tcp_io *io = t->io;
    if (io->ssl) {
        SSL_shutdown(io->ssl);
        SSL_free(io->ssl);
    }
    if (io->ssl_ctx)
        SSL_CTX_free(io->ssl_ctx);
    if (io->fd >= 0)
        close(io->fd);
    pthread_mutex_destroy(&io->tx_lock);
    free(io);
    t->io = NULL;
}

void sl_tcp_shutdown(sl_transport *t)
{
    if (!t || !t->io)
        return;
    sl_tcp_io *io = t->io;
    if (io->fd >= 0)
        shutdown(io->fd, SHUT_RDWR);
}
