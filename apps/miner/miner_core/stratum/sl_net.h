/* SPDX-License-Identifier: MIT */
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

/*
 * Stratum Local Direct Framed TCP transport (4-byte BE length prefix +
 * unpacked single-segment Cap'n Proto frame) and session loop.
 */
#ifndef SL_NET_H
#define SL_NET_H

#include "sl_proto.h"
#include "stratum_net.h"

#define SL_RX_BUF_CAP 65536u /* max inbound frame accepted by miner, bytes */

/*
 * Binary framed transport.
 * send_frame writes a complete framed message (4-byte BE prefix + payload) and returns 0 on OK.
 * recv_frame reads the 4-byte BE prefix and exact payload into buf (up to cap); returns:
 *   > 0 : payload length written to buf (also stored in *out_len)
 *     0 : clean EOF
 *    -2 : read timeout
 *    -1 : socket error or frame length violation (0 or > cap / SL_MAX_FRAME_SIZE)
 */
typedef struct {
    int (*send_frame)(void *io, const uint8_t *frame, size_t len);
    int (*recv_frame)(void *io, uint8_t *buf, size_t cap, size_t *out_len);
    void *io;
} sl_transport;

typedef enum {
    SL_EV_NONE = 0,
    SL_EV_REGISTERED,
    SL_EV_REGISTER_REFUSED,
    SL_EV_SET_TARGET,
    SL_EV_MINING_JOB,
    SL_EV_SHARE_RESPONSE,
    SL_EV_ERROR,
} sl_event_type;

typedef struct {
    sl_event_type       type;
    const sl_mining_job *job;         /* SL_EV_MINING_JOB (valid during callback) */
    uint8_t             share_id;     /* SL_EV_SHARE_RESPONSE */
    uint32_t            job_id;       /* SL_EV_SHARE_RESPONSE */
    uint16_t            share_status; /* SL_SHARE_* */
    uint8_t             block_found;  /* SL_EV_SHARE_RESPONSE */
    int                 share_matched;/* 1 if matched an in-flight (jobId, shareId) */
    double              share_diff;   /* difficulty of matched in-flight share */
    uint16_t            reg_status;   /* SL_EV_REGISTER_REFUSED */
    char                reason[SL_TEXT_MAX];
} sl_event;

/* Per-event callback; a non-zero return stops the session. */
typedef int (*sl_on_event)(void *ctx, sl_client *c, const sl_event *ev);

/* Optional binary traffic trace hook (tx=1 sent, tx=0 received, len=wire bytes). */
typedef void (*sl_trace_fn)(int tx, size_t wire_bytes);

void sl_set_trace(sl_trace_fn fn);
void sl_trace_frame(int tx, size_t wire_bytes);
int  sl_session_established(const sl_client *c);

int  sl_session_run(sl_client *c, sl_transport *t, const char *user_identity,
         const char *user_agent, uint64_t nominal_hash_rate, sl_on_event on_event, void *ctx);

int  sl_tcp_connect(sl_transport *t, const char *host, int port);
int  sl_tls_connect(sl_transport *t, const char *host, int port, const char *cafile);
void sl_tcp_close(sl_transport *t);
void sl_tcp_shutdown(sl_transport *t);

#endif /* SL_NET_H */
