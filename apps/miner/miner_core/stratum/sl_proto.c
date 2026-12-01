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

#include "sl_proto.h"
#include "hex.h"
#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SL_SCHEME_PREFIX     "stratum-local://"
#define SL_TLS_SCHEME_PREFIX "stratum-local+tls://"
#define SL_NONCE2_MIN        3
#define SL_NONCE2_OPEN       4
#define SL_WITNESS_WU        36u /* 2B marker+flag + 1B wit_cnt + 1B stack_cnt + 32B reserved */

static inline uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
    wr_le32(p, (uint32_t)v);
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static inline size_t words_for_bytes(size_t n)
{
    return (n + 7u) / 8u;
}

static inline uint64_t make_struct_ptr(int32_t word_off, uint16_t data_words, uint16_t ptr_words)
{
    uint32_t lo = ((uint32_t)word_off << 2) & 0xFFFFFFFCu;
    uint32_t hi = (uint32_t)data_words | ((uint32_t)ptr_words << 16);
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

static inline uint64_t make_byte_list_ptr(int32_t word_off, uint32_t byte_len)
{
    uint32_t lo = 1u | (((uint32_t)word_off << 2) & 0xFFFFFFFCu);
    uint32_t hi = 2u | (byte_len << 3);
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

/* Sign-extend 30-bit Cap'n Proto word offset. */
static inline int32_t ptr_offset(uint64_t ptr)
{
    int32_t raw = (int32_t)((uint32_t)(ptr & 0xFFFFFFFFu));
    return raw >> 2;
}

int sl_is_tls_url(const char *url)
{
    return url && strncmp(url, SL_TLS_SCHEME_PREFIX, sizeof(SL_TLS_SCHEME_PREFIX) - 1) == 0;
}

int sl_is_url(const char *url)
{
    return (url && strncmp(url, SL_SCHEME_PREFIX, sizeof(SL_SCHEME_PREFIX) - 1) == 0) ||
            sl_is_tls_url(url);
}

static void parse_query_kv(const char *q, char *payout, size_t payout_cap, char *graffiti,
        size_t graffiti_cap)
{
    while (q && *q) {
        const char *amp = strchr(q, '&');
        size_t      len = amp ? (size_t)(amp - q) : strlen(q);
        const char *eq  = memchr(q, '=', len);
        if (eq) {
            size_t      klen = (size_t)(eq - q);
            const char *val  = eq + 1;
            size_t      vlen = len - klen - 1u;
            if (payout && payout_cap > 0 && klen == 6u && memcmp(q, "payout", 6u) == 0) {
                size_t n = vlen < payout_cap - 1u ? vlen : payout_cap - 1u;
                memcpy(payout, val, n);
                payout[n] = '\0';
            } else if (graffiti && graffiti_cap > 0 && klen == 8u &&
                    memcmp(q, "graffiti", 8u) == 0) {
                size_t n = vlen < graffiti_cap - 1u ? vlen : graffiti_cap - 1u;
                memcpy(graffiti, val, n);
                graffiti[n] = '\0';
            }
        }
        q = amp ? amp + 1 : NULL;
    }
}

int sl_parse_url_ex(const char *url, char *host, size_t host_cap, int *port, char *payout,
        size_t payout_cap, char *graffiti, size_t graffiti_cap)
{
    if (payout && payout_cap > 0)
        payout[0] = '\0';
    if (graffiti && graffiti_cap > 0)
        graffiti[0] = '\0';
    if (!url || !host || host_cap < 2 || !port)
        return -1;
    if (!sl_is_url(url))
        return -1;

    int         is_tls = sl_is_tls_url(url);
    const char *p = url + (is_tls ? (sizeof(SL_TLS_SCHEME_PREFIX) - 1) : (sizeof(SL_SCHEME_PREFIX) - 1));
    if (!*p)
        return -1;

    const char *qmark = strchr(p, '?');
    const char *auth_end = qmark ? qmark : (p + strlen(p));
    if (auth_end == p)
        return -1;

    const char *host_start = p;
    const char *host_end   = NULL;
    int         pt         = is_tls ? SL_DEFAULT_TLS_PORT : SL_DEFAULT_PORT;

    if (*p == '[') {
        host_start     = p + 1;
        const char *rb = memchr(host_start, ']', (size_t)(auth_end - host_start));
        if (!rb || rb == host_start)
            return -1;
        host_end = rb;
        if (rb + 1 < auth_end) {
            if (rb[1] != ':' || rb + 2 >= auth_end)
                return -1;
            char   pbuf[16];
            size_t plen = (size_t)(auth_end - (rb + 2));
            if (plen >= sizeof pbuf)
                return -1;
            memcpy(pbuf, rb + 2, plen);
            pbuf[plen] = '\0';
            char *end  = NULL;
            long  v    = strtol(pbuf, &end, 10);
            if ((end && *end) || v <= 0 || v > 65535)
                return -1;
            pt = (int)v;
        }
    } else {
        const char *colon = NULL;
        for (const char *s = auth_end; s > p; s--) {
            if (s[-1] == ':') {
                colon = s - 1;
                break;
            }
        }
        if (colon) {
            if (colon == p || colon + 1 >= auth_end)
                return -1;
            char   pbuf[16];
            size_t plen = (size_t)(auth_end - (colon + 1));
            if (plen >= sizeof pbuf)
                return -1;
            memcpy(pbuf, colon + 1, plen);
            pbuf[plen] = '\0';
            char *end  = NULL;
            long  v    = strtol(pbuf, &end, 10);
            if ((end && *end) || v <= 0 || v > 65535)
                return -1;
            host_end = colon;
            pt       = (int)v;
        } else {
            host_end = auth_end;
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= host_cap)
        return -1;
    memcpy(host, host_start, hlen);
    host[hlen] = '\0';
    *port      = pt;

    if (qmark)
        parse_query_kv(qmark + 1, payout, payout_cap, graffiti, graffiti_cap);
    return 0;
}

int sl_parse_url(const char *url, char *host, size_t host_cap, int *port)
{
    return sl_parse_url_ex(url, host, host_cap, port, NULL, 0, NULL, 0);
}

void sl_client_init(sl_client *c)
{
    memset(c, 0, sizeof *c);
    c->difficulty = 1.0;
}

int sl_inflight_alloc(sl_client *c, uint32_t job_id, double diff, uint8_t *out_share_id)
{
    if (!c || !out_share_id || c->inflight_count >= SL_MAX_INFLIGHT)
        return -1;
    for (int i = 0; i < SL_MAX_INFLIGHT; i++) {
        uint8_t id = (uint8_t)(c->next_share_id + (uint8_t)i);
        if (!c->inflight[id].active) {
            c->inflight[id].active = 1;
            c->inflight[id].job_id = job_id;
            c->inflight[id].diff   = diff > 0.0 ? diff : 1.0;
            c->inflight_count++;
            c->next_share_id = (uint8_t)(id + 1u);
            *out_share_id    = id;
            return 0;
        }
    }
    return -1;
}

int sl_inflight_match(sl_client *c, uint32_t job_id, uint8_t share_id, double *out_diff)
{
    if (!c || !c->inflight[share_id].active || c->inflight[share_id].job_id != job_id)
        return 0;
    if (out_diff)
        *out_diff = c->inflight[share_id].diff;
    c->inflight[share_id].active = 0;
    if (c->inflight_count > 0)
        c->inflight_count--;
    return 1;
}

uint32_t sl_inflight_clear(sl_client *c, double *out_diff)
{
    uint32_t cleared = 0;
    double   dsum    = 0.0;
    if (!c)
        return 0;
    for (int i = 0; i < SL_MAX_INFLIGHT; i++) {
        if (c->inflight[i].active) {
            dsum += c->inflight[i].diff;
            c->inflight[i].active = 0;
            cleared++;
        }
    }
    c->inflight_count = 0;
    c->stale += cleared;
    if (out_diff)
        *out_diff = dsum;
    return cleared;
}

int sl_encode_register_req(uint8_t *out, size_t cap, const char *user_identity,
        const char *user_agent, uint64_t nominal_hash_rate)
{
    if (!out)
        return -1;
    size_t id_len  = user_identity ? strlen(user_identity) : 0;
    size_t ua_len  = user_agent ? strlen(user_agent) : 0;
    size_t id_wire = id_len ? id_len + 1u : 0;
    size_t ua_wire = ua_len ? ua_len + 1u : 0;
    size_t id_w    = words_for_bytes(id_wire);
    size_t ua_w    = words_for_bytes(ua_wire);

    /* Words: 0=hdr, 1=rootPtr, 2=envData, 3=envPtr, 4=hashrate, 5=idPtr, 6=uaPtr, 7+=blobs */
    size_t seg0_words    = 6u + id_w + ua_w;
    size_t payload_bytes = (1u + seg0_words) * 8u;
    size_t total_bytes   = 4u + payload_bytes;
    if (payload_bytes > SL_MAX_FRAME_SIZE || total_bytes > cap)
        return -1;

    memset(out, 0, total_bytes);
    wr_be32(out, (uint32_t)payload_bytes);
    uint8_t *p = out + 4;

    wr_le32(p + 0, 0u);
    wr_le32(p + 4, (uint32_t)seg0_words);
    wr_le64(p + 8, make_struct_ptr(0, 1, 1));
    wr_le16(p + 16, (uint16_t)SL_TAG_REGISTER_REQ);
    wr_le64(p + 24, make_struct_ptr(0, 1, 2));
    wr_le64(p + 32, nominal_hash_rate);

    size_t cur_w = 7u; /* word index in payload (Word 0..6 already used) */
    if (id_wire > 0) {
        int32_t off = (int32_t)cur_w - (5 + 1);
        wr_le64(p + 40, make_byte_list_ptr(off, (uint32_t)id_wire));
        memcpy(p + cur_w * 8u, user_identity, id_len);
        cur_w += id_w;
    }
    if (ua_wire > 0) {
        int32_t off = (int32_t)cur_w - (6 + 1);
        wr_le64(p + 48, make_byte_list_ptr(off, (uint32_t)ua_wire));
        memcpy(p + cur_w * 8u, user_agent, ua_len);
        cur_w += ua_w;
    }
    return (int)total_bytes;
}

int sl_encode_submit_share(uint8_t *out, size_t cap, const sl_submit_share *s)
{
    if (!out || !s)
        return -1;
    if (s->miner_extranonce_len == 0 || s->miner_extranonce_len > SL_MAX_EXTRANONCE ||
            !s->miner_extranonce)
        return -1;
    if (s->miner_graffiti_len > 0 && !s->miner_graffiti)
        return -1;
    if (s->miner_vouts_len > 0 && !s->miner_vouts)
        return -1;
    if (s->coinbase_weight_need == 0 || s->coinbase_weight_need > 4000000u)
        return -1;

    size_t xn_w = words_for_bytes(s->miner_extranonce_len);
    size_t gr_w = words_for_bytes(s->miner_graffiti_len);
    size_t vo_w = words_for_bytes(s->miner_vouts_len);

    /* Words: 0=hdr, 1=rootPtr, 2=envData, 3=envPtr, 4..6=data(3), 7..9=ptrs(3), 10+=blobs */
    size_t seg0_words    = 9u + xn_w + gr_w + vo_w;
    size_t payload_bytes = (1u + seg0_words) * 8u;
    size_t total_bytes   = 4u + payload_bytes;
    if (payload_bytes > SL_MAX_FRAME_SIZE || total_bytes > cap)
        return -1;

    memset(out, 0, total_bytes);
    wr_be32(out, (uint32_t)payload_bytes);
    uint8_t *p = out + 4;

    wr_le32(p + 0, 0u);
    wr_le32(p + 4, (uint32_t)seg0_words);
    wr_le64(p + 8, make_struct_ptr(0, 1, 1));
    wr_le16(p + 16, (uint16_t)SL_TAG_SUBMIT_SHARE);
    wr_le64(p + 24, make_struct_ptr(0, 3, 3));

    /* Data Word 0 (Word 4): shareId@0, pad@1, minerVoutCount@2..3, jobId@4..7 */
    p[32] = s->share_id;
    wr_le16(p + 34, s->miner_vout_count);
    wr_le32(p + 36, s->job_id);
    /* Data Word 1 (Word 5): nonce@0..3, ntime@4..7 */
    wr_le32(p + 40, s->nonce);
    wr_le32(p + 44, s->ntime);
    /* Data Word 2 (Word 6): version@0..3, coinbaseWeightNeed@4..7 */
    wr_le32(p + 48, s->version);
    wr_le32(p + 52, s->coinbase_weight_need);

    size_t cur_w = 10u;
    /* Ptr 0 (Word 7): minerExtranonce */
    {
        int32_t off = (int32_t)cur_w - (7 + 1);
        wr_le64(p + 56, make_byte_list_ptr(off, (uint32_t)s->miner_extranonce_len));
        memcpy(p + cur_w * 8u, s->miner_extranonce, s->miner_extranonce_len);
        cur_w += xn_w;
    }
    /* Ptr 1 (Word 8): minerGraffiti */
    if (s->miner_graffiti_len > 0) {
        int32_t off = (int32_t)cur_w - (8 + 1);
        wr_le64(p + 64, make_byte_list_ptr(off, (uint32_t)s->miner_graffiti_len));
        memcpy(p + cur_w * 8u, s->miner_graffiti, s->miner_graffiti_len);
        cur_w += gr_w;
    }
    /* Ptr 2 (Word 9): minerVouts */
    if (s->miner_vouts_len > 0) {
        int32_t off = (int32_t)cur_w - (9 + 1);
        wr_le64(p + 72, make_byte_list_ptr(off, (uint32_t)s->miner_vouts_len));
        memcpy(p + cur_w * 8u, s->miner_vouts, s->miner_vouts_len);
        cur_w += vo_w;
    }
    return (int)total_bytes;
}

/* Decode a struct pointer at word index ptr_w inside seg0 (which has seg0_words words). */
static int follow_struct_ptr(const uint8_t *seg0, size_t seg0_words, size_t ptr_w,
        size_t *out_data_w, uint16_t *out_dw, uint16_t *out_pw)
{
    if (ptr_w >= seg0_words)
        return -1;
    uint64_t raw = rd_le64(seg0 + ptr_w * 8u);
    if (raw == 0)
        return -1;
    if ((raw & 3u) != 0u) /* must be struct pointer (00b) */
        return -1;
    int32_t  off = ptr_offset(raw);
    uint16_t dw  = (uint16_t)((raw >> 32) & 0xFFFFu);
    uint16_t pw  = (uint16_t)((raw >> 48) & 0xFFFFu);
    int64_t  tw  = (int64_t)ptr_w + 1 + (int64_t)off;
    if (tw < 0 || (uint64_t)tw + (uint64_t)dw + (uint64_t)pw > (uint64_t)seg0_words)
        return -1;
    *out_data_w = (size_t)tw;
    *out_dw     = dw;
    *out_pw     = pw;
    return 0;
}

/* Decode a Data or Text (1-byte list) pointer at slot idx of a struct's pointer section. */
static int read_byte_list(const uint8_t *seg0, size_t seg0_words, size_t ptr_base_w, uint16_t pw,
        uint16_t idx, int is_text, sl_slice *out)
{
    out->ptr = NULL;
    out->len = 0;
    if (idx >= pw)
        return 0; /* missing pointer in older schema defaults to empty */
    size_t ptr_w = ptr_base_w + idx;
    if (ptr_w >= seg0_words)
        return -1;
    uint64_t raw = rd_le64(seg0 + ptr_w * 8u);
    if (raw == 0)
        return 0; /* NULL pointer -> empty slice */
    if ((raw & 3u) != 1u) /* must be list pointer (01b) */
        return -1;
    uint32_t elem_size = (uint32_t)((raw >> 32) & 7u);
    if (elem_size != 2u) /* 1-byte element list */
        return -1;
    uint32_t byte_len = (uint32_t)(raw >> 35);
    int32_t  off      = ptr_offset(raw);
    int64_t  tw       = (int64_t)ptr_w + 1 + (int64_t)off;
    size_t   nwords   = words_for_bytes(byte_len);
    if (tw < 0 || (uint64_t)tw + (uint64_t)nwords > (uint64_t)seg0_words)
        return -1;

    const uint8_t *data = seg0 + (size_t)tw * 8u;
    if (is_text) {
        if (byte_len == 0)
            return 0;
        if (data[byte_len - 1u] != '\0')
            return -1;
        out->ptr = data;
        out->len = byte_len - 1u;
        return 0;
    }
    if (byte_len > 0) {
        out->ptr = data;
        out->len = byte_len;
    }
    return 0;
}

static inline uint8_t data_u8(const uint8_t *d, size_t dbytes, size_t off)
{
    return (off + 1u <= dbytes) ? d[off] : 0u;
}

static inline uint16_t data_u16(const uint8_t *d, size_t dbytes, size_t off)
{
    return (off + 2u <= dbytes) ? rd_le16(d + off) : 0u;
}

static inline uint32_t data_u32(const uint8_t *d, size_t dbytes, size_t off)
{
    return (off + 4u <= dbytes) ? rd_le32(d + off) : 0u;
}

static inline uint64_t data_u64(const uint8_t *d, size_t dbytes, size_t off)
{
    return (off + 8u <= dbytes) ? rd_le64(d + off) : 0u;
}

int sl_decode_frame(const uint8_t *payload, size_t payload_len, sl_msg *out)
{
    if (!payload || !out || payload_len < 32u || (payload_len & 7u) != 0 ||
            payload_len > SL_MAX_FRAME_SIZE)
        return SL_DECODE_ERR;

    memset(out, 0, sizeof *out);

    uint32_t num_segs_m1 = rd_le32(payload + 0);
    uint32_t seg0_words  = rd_le32(payload + 4);
    if (num_segs_m1 != 0u) /* single-segment only */
        return SL_DECODE_ERR;
    if ((size_t)seg0_words != (payload_len / 8u) - 1u)
        return SL_DECODE_ERR;

    const uint8_t *seg0 = payload + 8;

    size_t   env_w = 0;
    uint16_t env_dw = 0, env_pw = 0;
    if (follow_struct_ptr(seg0, seg0_words, 0, &env_w, &env_dw, &env_pw) != 0)
        return SL_DECODE_ERR;
    if (env_dw < 1u || env_pw < 1u)
        return SL_DECODE_ERR;

    uint16_t tag = rd_le16(seg0 + env_w * 8u);
    out->tag     = tag;

    if (tag > SL_TAG_SET_TARGET)
        return SL_DECODE_UNKNOWN_TAG;

    size_t   body_w = 0;
    uint16_t dw = 0, pw = 0;
    if (follow_struct_ptr(seg0, seg0_words, env_w + env_dw, &body_w, &dw, &pw) != 0)
        return SL_DECODE_ERR;

    const uint8_t *d      = seg0 + body_w * 8u;
    size_t         dbytes = (size_t)dw * 8u;
    size_t         pbase  = body_w + dw;

    switch (tag) {
    case SL_TAG_REGISTER_RESP: {
        sl_register_resp *r = &out->u.reg_resp;
        r->status           = data_u16(d, dbytes, 0);
        r->network_magic    = data_u32(d, dbytes, 4);
        if (read_byte_list(seg0, seg0_words, pbase, pw, 0, 1, &r->server_identity) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 1, 1, &r->server_agent) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 2, 0, &r->session_extranonce) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 3, 1, &r->reject_reason) != 0)
            return SL_DECODE_ERR;
        return SL_DECODE_OK;
    }
    case SL_TAG_MINING_JOB: {
        sl_mining_job *j        = &out->u.job;
        j->job_id               = data_u32(d, dbytes, 0);
        j->version_rolling_mask = data_u32(d, dbytes, 4);
        j->coinbase_version     = data_u32(d, dbytes, 8);
        j->coinbase_sequence    = data_u32(d, dbytes, 12);
        j->coinbase_locktime    = data_u32(d, dbytes, 16);
        j->template_vout_count  = data_u16(d, dbytes, 20);
        j->tx_count             = data_u16(d, dbytes, 22);
        j->version              = data_u32(d, dbytes, 24);
        j->ntime                = data_u32(d, dbytes, 28);
        j->nbits                = data_u32(d, dbytes, 32);
        j->height               = data_u32(d, dbytes, 36);
        j->total_sats           = data_u64(d, dbytes, 40);
        j->unallocated_sats     = data_u64(d, dbytes, 48);
        j->coinbase_weight_budget = data_u32(d, dbytes, 56);
        j->graffiti_budget      = data_u8(d, dbytes, 60);
        j->script_sig_len       = data_u8(d, dbytes, 61);
        if (read_byte_list(seg0, seg0_words, pbase, pw, 0, 0, &j->script_sig_head) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 1, 0, &j->template_graffiti) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 2, 0, &j->script_sig_tail) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 3, 0, &j->template_vouts) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 4, 0, &j->merkle_path) != 0 ||
                read_byte_list(seg0, seg0_words, pbase, pw, 5, 0, &j->prev_hash) != 0)
            return SL_DECODE_ERR;
        return SL_DECODE_OK;
    }
    case SL_TAG_SHARE_RESP: {
        sl_share_resp *r = &out->u.share_resp;
        r->share_id      = data_u8(d, dbytes, 0);
        r->block_found   = (uint8_t)(data_u8(d, dbytes, 1) & 1u);
        r->status        = data_u16(d, dbytes, 2);
        r->job_id        = data_u32(d, dbytes, 4);
        if (read_byte_list(seg0, seg0_words, pbase, pw, 0, 1, &r->reason) != 0)
            return SL_DECODE_ERR;
        return SL_DECODE_OK;
    }
    case SL_TAG_SET_TARGET: {
        sl_slice tgt;
        if (read_byte_list(seg0, seg0_words, pbase, pw, 0, 0, &tgt) != 0 || tgt.len != 32u)
            return SL_DECODE_ERR;
        memcpy(out->u.set_target.target_le, tgt.ptr, 32u);
        return SL_DECODE_OK;
    }
    default:
        /* Client does not expect RegisterRequest or SubmitShare from server. */
        return SL_DECODE_ERR;
    }
}

size_t sl_compact_size_len(uint32_t n)
{
    if (n < 253u)
        return 1u;
    if (n <= 0xFFFFu)
        return 3u;
    return 5u;
}

size_t sl_compact_size_write(uint8_t *out, uint32_t n)
{
    if (n < 253u) {
        out[0] = (uint8_t)n;
        return 1u;
    }
    if (n <= 0xFFFFu) {
        out[0] = 0xFDu;
        wr_le16(out + 1, (uint16_t)n);
        return 3u;
    }
    out[0] = 0xFEu;
    wr_le32(out + 1, n);
    return 5u;
}

size_t sl_compact_size_delta(uint32_t base, uint32_t added)
{
    return sl_compact_size_len(base + added) - sl_compact_size_len(base);
}

static int read_compact_size(const uint8_t *buf, size_t len, size_t *pos, uint64_t *val)
{
    if (*pos >= len)
        return -1;
    uint8_t tag = buf[(*pos)++];
    if (tag < 253u) {
        *val = tag;
        return 0;
    }
    if (tag == 253u) {
        if (*pos + 2u > len)
            return -1;
        *val = rd_le16(buf + *pos);
        *pos += 2u;
        return (*val >= 253u) ? 0 : -1;
    }
    if (tag == 254u) {
        if (*pos + 4u > len)
            return -1;
        *val = rd_le32(buf + *pos);
        *pos += 4u;
        return (*val > 0xFFFFu) ? 0 : -1;
    }
    if (*pos + 8u > len)
        return -1;
    *val = rd_le64(buf + *pos);
    *pos += 8u;
    return (*val > 0xFFFFFFFFu) ? 0 : -1;
}

static int sum_txouts(const uint8_t *buf, size_t len, uint16_t count, uint64_t *out_sum)
{
    size_t   pos = 0;
    uint64_t sum = 0;
    for (uint16_t i = 0; i < count; i++) {
        if (pos + 8u > len)
            return -1;
        uint64_t v = rd_le64(buf + pos);
        pos += 8u;
        if (sum + v < sum)
            return -1;
        sum += v;
        uint64_t slen = 0;
        if (read_compact_size(buf, len, &pos, &slen) != 0)
            return -1;
        if (slen > len - pos)
            return -1;
        pos += (size_t)slen;
    }
    if (pos != len)
        return -1;
    *out_sum = sum;
    return 0;
}

int sl_validate_job(const sl_mining_job *job)
{
    if (!job)
        return -1;
    if (job->prev_hash.len != 32u || !job->prev_hash.ptr)
        return -1;
    if ((job->merkle_path.len % 32u) != 0u)
        return -1;
    if (job->merkle_path.len / 32u > SL_MAX_MERKLE)
        return -1;
    if (job->script_sig_len == 1u || job->script_sig_len > SL_MAX_SCRIPTSIG)
        return -1;
    if (job->script_sig_len > 0u && job->graffiti_budget != 0u)
        return -1;
    if (job->template_vout_count == 0u && job->template_vouts.len > 0u)
        return -1;
    if (job->unallocated_sats > job->total_sats)
        return -1;
    if (job->unallocated_sats > 0u) {
        uint64_t tv_sum = 0;
        if (sum_txouts(job->template_vouts.ptr, job->template_vouts.len, job->template_vout_count,
                    &tv_sum) != 0)
            return -1;
        if (tv_sum + job->unallocated_sats < tv_sum ||
                tv_sum + job->unallocated_sats != job->total_sats)
            return -1;
    }
    return 0;
}

int sl_build_job_parts(const sl_mining_job *job, const uint8_t *session_xnonce,
        size_t session_xnonce_len, const uint8_t *miner_graffiti, size_t miner_graffiti_len,
        const uint8_t *miner_vouts, size_t miner_vouts_len, uint16_t miner_vout_count,
        uint32_t max_version_mask, sl_job_meta *meta, char *coinb1_hex, size_t coinb1_cap,
        char *coinb2_hex, size_t coinb2_cap, char *merkle_hex, size_t merkle_cap)
{
    if (!job || !session_xnonce || session_xnonce_len == 0 ||
            session_xnonce_len > SL_MAX_SESSION_EXTRANONCE || !meta || !coinb1_hex || !coinb2_hex ||
            !merkle_hex)
        return -1;
    if (sl_validate_job(job) != 0)
        return -1;

    if (miner_graffiti_len > job->graffiti_budget)
        return -1;
    if (miner_vout_count == 0u && miner_vouts_len > 0u)
        return -1;

    size_t fixed_ss = job->script_sig_head.len + job->template_graffiti.len + miner_graffiti_len +
            job->script_sig_tail.len;

    size_t xnonce2_len = 0;
    if (job->script_sig_len == 0u) {
        /* Open mode: choose 4-byte rolling counter (or 3 if tight), <= 16 total extranonce. */
        size_t max_xn  = SL_MAX_EXTRANONCE - session_xnonce_len;
        size_t ss_room = (fixed_ss + session_xnonce_len < SL_MAX_SCRIPTSIG) ?
                (SL_MAX_SCRIPTSIG - fixed_ss - session_xnonce_len) :
                0u;
        xnonce2_len    = SL_NONCE2_OPEN;
        if (xnonce2_len > max_xn)
            xnonce2_len = max_xn;
        if (xnonce2_len > ss_room)
            xnonce2_len = ss_room;
        if (xnonce2_len < SL_NONCE2_MIN)
            return -1;
    } else {
        /* Closed mode: exact scriptSigLen required; minerGraffiti must be empty. */
        if (miner_graffiti_len != 0u)
            return -1;
        if (fixed_ss + session_xnonce_len >= job->script_sig_len)
            return -1;
        xnonce2_len = job->script_sig_len - fixed_ss - session_xnonce_len;
        if (xnonce2_len < SL_NONCE2_MIN || session_xnonce_len + xnonce2_len > SL_MAX_EXTRANONCE)
            return -1;
    }

    size_t miner_xn_len = session_xnonce_len + xnonce2_len;
    size_t total_ss_len = fixed_ss + miner_xn_len;
    if (total_ss_len < 2u || total_ss_len > SL_MAX_SCRIPTSIG)
        return -1;

    /* Check coinbaseWeightBudget per BIP Section 4.3. */
    size_t   cs_delta = sl_compact_size_delta(job->template_vout_count, miner_vout_count);
    uint64_t add_wu   = ((uint64_t)miner_xn_len + (uint64_t)miner_graffiti_len +
                                (uint64_t)miner_vouts_len + (uint64_t)cs_delta) *
            4u;
    if (add_wu > job->coinbase_weight_budget)
        return -1;

    /* Build coinb1: nVersion(4) || vin(1) || prevout_hash(32) || prevout_n(4) ||
     *               CompactSize(total_ss_len) || scriptSigHead */
    size_t ss_cs_len  = sl_compact_size_len((uint32_t)total_ss_len);
    size_t cb1_bytes  = 4u + 1u + 32u + 4u + ss_cs_len + job->script_sig_head.len;
    if (cb1_bytes * 2u + 1u > coinb1_cap)
        return -1;

    uint8_t cb1_buf[256];
    if (cb1_bytes > sizeof cb1_buf)
        return -1;
    size_t pos = 0;
    wr_le32(cb1_buf + pos, job->coinbase_version);
    pos += 4u;
    cb1_buf[pos++] = 1u;
    memset(cb1_buf + pos, 0, 32u);
    pos += 32u;
    wr_le32(cb1_buf + pos, 0xFFFFFFFFu);
    pos += 4u;
    pos += sl_compact_size_write(cb1_buf + pos, (uint32_t)total_ss_len);
    if (job->script_sig_head.len > 0u) {
        memcpy(cb1_buf + pos, job->script_sig_head.ptr, job->script_sig_head.len);
        pos += job->script_sig_head.len;
    }
    hex_encode(coinb1_hex, cb1_buf, pos);

    /* Build coinb2: templateGraffiti || minerGraffiti || scriptSigTail ||
     *               nSequence(4) || CompactSize(vout_total) || minerVouts ||
     *               templateVouts || nLockTime(4) */
    uint32_t vout_total = (uint32_t)miner_vout_count + (uint32_t)job->template_vout_count;
    size_t   vo_cs_len  = sl_compact_size_len(vout_total);
    size_t   cb2_bytes  = job->template_graffiti.len + miner_graffiti_len +
            job->script_sig_tail.len + 4u + vo_cs_len + miner_vouts_len +
            job->template_vouts.len + 4u;
    if (cb2_bytes * 2u + 1u > coinb2_cap)
        return -1;

    /* Encode coinb2 directly into hex without needing a large stack buffer. */
    char   *o = coinb2_hex;
    uint8_t tmp[16];
    if (job->template_graffiti.len > 0u) {
        hex_encode(o, job->template_graffiti.ptr, job->template_graffiti.len);
        o += job->template_graffiti.len * 2u;
    }
    if (miner_graffiti_len > 0u) {
        hex_encode(o, miner_graffiti, miner_graffiti_len);
        o += miner_graffiti_len * 2u;
    }
    if (job->script_sig_tail.len > 0u) {
        hex_encode(o, job->script_sig_tail.ptr, job->script_sig_tail.len);
        o += job->script_sig_tail.len * 2u;
    }
    wr_le32(tmp, job->coinbase_sequence);
    hex_encode(o, tmp, 4u);
    o += 8u;
    size_t vcs = sl_compact_size_write(tmp, vout_total);
    hex_encode(o, tmp, vcs);
    o += vcs * 2u;
    if (miner_vouts_len > 0u) {
        hex_encode(o, miner_vouts, miner_vouts_len);
        o += miner_vouts_len * 2u;
    }
    if (job->template_vouts.len > 0u) {
        hex_encode(o, job->template_vouts.ptr, job->template_vouts.len);
        o += job->template_vouts.len * 2u;
    }
    wr_le32(tmp, job->coinbase_locktime);
    hex_encode(o, tmp, 4u);
    o += 8u;
    *o = '\0';

    /* Build comma-separated merkle branches hex (internal SHA256d order). */
    size_t n_merkle = job->merkle_path.len / 32u;
    size_t mpos     = 0;
    merkle_hex[0]   = '\0';
    for (size_t i = 0; i < n_merkle; i++) {
        size_t need = (i ? 1u : 0u) + 64u + 1u;
        if (mpos + need > merkle_cap)
            return -1;
        if (i > 0u)
            merkle_hex[mpos++] = ',';
        hex_encode(merkle_hex + mpos, job->merkle_path.ptr + i * 32u, 32u);
        mpos += 64u;
    }

    /* Convert prevHash from consensus wire order (LE) to SV1 word-reversed hex. */
    uint8_t ph_sv1[32];
    for (int w = 0; w < 8; w++) {
        ph_sv1[w * 4 + 0] = job->prev_hash.ptr[w * 4 + 3];
        ph_sv1[w * 4 + 1] = job->prev_hash.ptr[w * 4 + 2];
        ph_sv1[w * 4 + 2] = job->prev_hash.ptr[w * 4 + 1];
        ph_sv1[w * 4 + 3] = job->prev_hash.ptr[w * 4 + 0];
    }

    uint32_t eff_mask = job->version_rolling_mask;
    if (max_version_mask != 0u)
        eff_mask &= max_version_mask;

    size_t legacy_cb_bytes     = cb1_bytes + miner_xn_len + cb2_bytes;
    meta->xnonce2_size         = (int)xnonce2_len;
    meta->coinbase_weight_need = (uint32_t)(legacy_cb_bytes * 4u + SL_WITNESS_WU);
    meta->version_mask         = eff_mask;
    snprintf(meta->version_hex, sizeof meta->version_hex, "%08x", job->version);
    hex_encode(meta->prevhash_sv1_hex, ph_sv1, 32u);
    snprintf(meta->nbits_hex, sizeof meta->nbits_hex, "%08x", job->nbits);
    snprintf(meta->ntime_hex, sizeof meta->ntime_hex, "%08x", job->ntime);
    hex_encode(meta->xnonce1_hex, session_xnonce, session_xnonce_len);
    snprintf(meta->mask_hex, sizeof meta->mask_hex, "%08x", eff_mask);
    return 0;
}

void sl_target_le_to_be(const uint8_t target_le[32], uint8_t target_be[32])
{
    for (int i = 0; i < 32; i++)
        target_be[i] = target_le[31 - i];
}

double sl_target_to_diff(const uint8_t target_le[32])
{
    /* diff1_target = 0x00000000ffff0000...0000 (BE bytes 4..5 = 0xff, 0xff) */
    uint8_t tbe[32];
    sl_target_le_to_be(target_le, tbe);

    double td = 0.0;
    double d1 = 0.0;
    for (int i = 0; i < 32; i++) {
        uint8_t d1b = (i == 4 || i == 5) ? 0xFFu : 0x00u;
        td          = td * 256.0 + (double)tbe[i];
        d1          = d1 * 256.0 + (double)d1b;
    }
    return td > 0.0 ? d1 / td : 0.0;
}

int sl_hash_meets_target_be(const uint8_t h_be[32], const uint8_t target_be[32])
{
    return memcmp(h_be, target_be, 32u) <= 0;
}

/* --- Bitcoin address -> scriptPubKey (Bech32/Bech32m + Base58Check) --- */

static uint32_t bech32_polymod_step(uint32_t pre)
{
    uint8_t b = (uint8_t)(pre >> 25);
    return ((pre & 0x1FFFFFFu) << 5) ^ (-((b >> 0) & 1u) & 0x3b6a57b2u) ^
            (-((b >> 1) & 1u) & 0x26508e6du) ^ (-((b >> 2) & 1u) & 0x1ea119fau) ^
            (-((b >> 3) & 1u) & 0x3d4233ddu) ^ (-((b >> 4) & 1u) & 0x2a1462b3u);
}

static int bech32_decode_segwit(const char *addr, int *out_ver, uint8_t *prog, size_t *out_len)
{
    static const int8_t charset_rev[128] = {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
        -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
         1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
        -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
         1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
    };

    size_t len = strlen(addr);
    if (len < 8u || len > 90u)
        return -1;

    int    has_lower = 0, has_upper = 0;
    size_t sep = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)addr[i];
        if (ch < 33u || ch > 126u)
            return -1;
        if (ch >= 'a' && ch <= 'z')
            has_lower = 1;
        if (ch >= 'A' && ch <= 'Z')
            has_upper = 1;
        if (ch == '1')
            sep = i;
    }
    if ((has_lower && has_upper) || sep < 1u || sep + 7u > len)
        return -1;

    char hrp[8];
    if (sep >= sizeof hrp)
        return -1;
    for (size_t i = 0; i < sep; i++) {
        unsigned char ch = (unsigned char)addr[i];
        hrp[i]           = (char)((ch >= 'A' && ch <= 'Z') ? (ch + 32) : ch);
    }
    hrp[sep] = '\0';
    if (strcmp(hrp, "bc") != 0 && strcmp(hrp, "tb") != 0 && strcmp(hrp, "bcrt") != 0)
        return -1;

    uint32_t chk = 1u;
    for (size_t i = 0; i < sep; i++)
        chk = bech32_polymod_step(chk) ^ ((uint8_t)hrp[i] >> 5);
    chk = bech32_polymod_step(chk);
    for (size_t i = 0; i < sep; i++)
        chk = bech32_polymod_step(chk) ^ ((uint8_t)hrp[i] & 0x1Fu);

    size_t  data_len = len - sep - 1u;
    uint8_t data[90];
    for (size_t i = 0; i < data_len; i++) {
        unsigned char ch = (unsigned char)addr[sep + 1u + i];
        int8_t        v  = (ch < 128u) ? charset_rev[ch] : -1;
        if (v < 0)
            return -1;
        data[i] = (uint8_t)v;
        chk     = bech32_polymod_step(chk) ^ (uint32_t)v;
    }

    int is_bech32  = (chk == 1u);
    int is_bech32m = (chk == 0x2bc830a3u);
    if (!is_bech32 && !is_bech32m)
        return -1;

    if (data_len < 7u)
        return -1;
    int witver = data[0];
    if (witver > 16)
        return -1;
    if (witver == 0 && !is_bech32)
        return -1;
    if (witver != 0 && !is_bech32m)
        return -1;

    /* Convert 5-bit groups (data[1..data_len-7]) to 8-bit bytes. */
    size_t   payload_5 = data_len - 7u;
    uint32_t acc       = 0;
    int      bits      = 0;
    size_t   out_pos   = 0;
    for (size_t i = 0; i < payload_5; i++) {
        acc = (acc << 5) | data[1u + i];
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            if (out_pos >= 40u)
                return -1;
            prog[out_pos++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xFFu) != 0u)
        return -1;
    if (out_pos < 2u || out_pos > 40u)
        return -1;

    *out_ver = witver;
    *out_len = out_pos;
    return 0;
}

static int base58check_decode_25(const char *addr, uint8_t out[25])
{
    static const int8_t b58_rev[128] = {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8, -1, -1, -1, -1, -1, -1,
        -1,  9, 10, 11, 12, 13, 14, 15, 16, -1, 17, 18, 19, 20, 21, -1,
        22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, -1, -1, -1, -1, -1,
        -1, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, -1, 44, 45, 46,
        47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, -1, -1, -1, -1, -1,
    };

    size_t len = strlen(addr);
    if (len < 25u || len > 40u)
        return -1;

    size_t zeros = 0;
    while (zeros < len && addr[zeros] == '1')
        zeros++;

    uint8_t buf[32];
    memset(buf, 0, sizeof buf);
    for (size_t i = zeros; i < len; i++) {
        unsigned char ch = (unsigned char)addr[i];
        int8_t        v  = (ch < 128u) ? b58_rev[ch] : -1;
        if (v < 0)
            return -1;
        uint32_t carry = (uint32_t)v;
        for (int j = (int)sizeof(buf) - 1; j >= 0; j--) {
            carry += (uint32_t)buf[j] * 58u;
            buf[j] = (uint8_t)(carry & 0xFFu);
            carry >>= 8;
        }
        if (carry != 0u)
            return -1;
    }

    size_t first = 0;
    while (first < sizeof(buf) && buf[first] == 0u)
        first++;
    size_t nbytes = zeros + (sizeof(buf) - first);
    if (nbytes != 25u)
        return -1;

    memset(out, 0, zeros);
    memcpy(out + zeros, buf + first, sizeof(buf) - first);

    uint8_t digest[32];
    sha256d(out, 21u, digest);
    if (memcmp(digest, out + 21u, 4u) != 0)
        return -1;
    return 0;
}

int sl_addr_to_scriptpubkey(const char *addr, uint8_t *script, size_t *script_len)
{
    if (!addr || !*addr || !script || !script_len)
        return -1;

    /* 1. Try Bech32 / Bech32m (bc1, tb1, bcrt1). */
    int     witver   = 0;
    uint8_t prog[40] = { 0 };
    size_t  plen     = 0;
    if (bech32_decode_segwit(addr, &witver, prog, &plen) == 0) {
        if (witver == 0 && plen == 20u) {
            script[0] = 0x00u;
            script[1] = 0x14u;
            memcpy(script + 2, prog, 20u);
            *script_len = 22u;
            return 0;
        }
        if (witver == 0 && plen == 32u) {
            script[0] = 0x00u;
            script[1] = 0x20u;
            memcpy(script + 2, prog, 32u);
            *script_len = 34u;
            return 0;
        }
        if (witver == 1 && plen == 32u) {
            script[0] = 0x51u;
            script[1] = 0x20u;
            memcpy(script + 2, prog, 32u);
            *script_len = 34u;
            return 0;
        }
        return -1;
    }

    /* 2. Try Base58Check (P2PKH: 0x00/0x6f, P2SH: 0x05/0xc4). */
    uint8_t raw[25];
    if (base58check_decode_25(addr, raw) != 0)
        return -1;

    if (raw[0] == 0x00u || raw[0] == 0x6fu) {
        script[0] = 0x76u; /* OP_DUP */
        script[1] = 0xa9u; /* OP_HASH160 */
        script[2] = 0x14u; /* PUSH 20 */
        memcpy(script + 3, raw + 1, 20u);
        script[23]  = 0x88u; /* OP_EQUALVERIFY */
        script[24]  = 0xacu; /* OP_CHECKSIG */
        *script_len = 25u;
        return 0;
    }
    if (raw[0] == 0x05u || raw[0] == 0xc4u) {
        script[0] = 0xa9u; /* OP_HASH160 */
        script[1] = 0x14u; /* PUSH 20 */
        memcpy(script + 2, raw + 1, 20u);
        script[22]  = 0x87u; /* OP_EQUAL */
        *script_len = 23u;
        return 0;
    }
    return -1;
}

size_t sl_build_txout(uint8_t *out, size_t cap, uint64_t sats, const uint8_t *script,
        size_t script_len)
{
    if (!out || !script || script_len == 0u || script_len > SL_MAX_SCRIPTPUBKEY)
        return 0;
    size_t cs_len = sl_compact_size_len((uint32_t)script_len);
    size_t total  = 8u + cs_len + script_len;
    if (total > cap)
        return 0;
    wr_le64(out, sats);
    sl_compact_size_write(out + 8u, (uint32_t)script_len);
    memcpy(out + 8u + cs_len, script, script_len);
    return total;
}
