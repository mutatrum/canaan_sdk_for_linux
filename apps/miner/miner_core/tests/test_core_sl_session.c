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

/*
 * End-to-end core_miner Stratum Local session test:
 * Exercises core_stratum.c (on_sl_event, on_sl_mining_job, on_sl_set_target,
 * on_sl_share_response) + core_nonce.c (nonce_cb -> verify -> SubmitShare).
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hex.h"
#include "miner_ipc.h"
#include "osif.h"
#include "pool.h"
#include "sha256.h"
#include "sl_net.h"
#include "sl_proto.h"
#include "work.h"

static mc_asic_job g_tmpl;
static int         g_tmpl_n;

static char g_log[128][256];
static int  g_log_n;

static uint8_t g_sent_frames[8][512];
static size_t  g_sent_lens[8];
static int     g_sent_n;

static int mock_sl_send_frame(void *io, const uint8_t *frame, size_t len)
{
    (void)io;
    if (g_sent_n < 8 && len <= sizeof g_sent_frames[0]) {
        memcpy(g_sent_frames[g_sent_n], frame, len);
        g_sent_lens[g_sent_n] = len;
    }
    g_sent_n++;
    return 0;
}

static sl_transport g_mock_sl = { mock_sl_send_frame, NULL, NULL };

osif_status_t osif_ipc_init(osif_ipc_t **h, osif_ipc_recv_cb cb, const char *path, int is_server)
{
    (void)cb;
    (void)path;
    (void)is_server;
    if (h)
        *h = NULL;
    return OSIF_OK;
}

osif_status_t osif_ipc_send(osif_ipc_t *h, uint32_t type, const void *data, int len)
{
    (void)h;
    if (type == MSG_ASIC_JOB && data && len == (int)sizeof(mc_asic_job)) {
        memcpy(&g_tmpl, data, sizeof g_tmpl);
        g_tmpl_n++;
    }
    return OSIF_OK;
}

void osif_log(osif_loglvl_t lvl, const char *fmt, ...)
{
    (void)lvl;
    if (g_log_n >= (int)(sizeof g_log / sizeof g_log[0]))
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_log[g_log_n], sizeof g_log[0], fmt, ap);
    va_end(ap);
    g_log_n++;
}

static const char *log_find(const char *needle)
{
    for (int i = 0; i < g_log_n; i++)
        if (strstr(g_log[i], needle))
            return g_log[i];
    return NULL;
}

void osif_sleep_ms(uint32_t ms)
{
    (void)ms;
}

#define main core_miner_main_unused
#include "core_miner_tu.h"
#undef main

static const char TV3_MINING_JOB[] =
        "00000000240000000000000001000100020000000000000000000000"
        "0800060065000000e0ffff1f02000000ffffffff000000000100040000000020"
        "00f15365978a051740d10c00a04f9b1500000000a04f9b1500000000401f0000"
        "20000000150000003a000000000000000000000000000000000000000d000000"
        "7a01000021000000020200003d000000020100000320a107534cff0000000000"
        "00000000266a24aa21a9ed000000000000000000000000000000000000000000"
        "000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        "bbbbbbbbbbbbbbbbbbbbbbbbab948491071265ad552351d0ad625745668da54b"
        "017201000000000000000000";

static uint32_t rd_le32_test(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(void)
{
    mc_pipeline pipe;
    mc_pipeline_init(&pipe);

    sl_client sl;
    sl_client_init(&sl);
    sl.state                  = SL_REGISTERED;
    sl.network_magic          = SL_MAGIC_MAINNET;
    sl.session_extranonce_len = 4;
    sl.session_extranonce[0]  = 0x01;
    sl.session_extranonce[1]  = 0x02;
    sl.session_extranonce[2]  = 0x03;
    sl.session_extranonce[3]  = 0x04;

    /* Set an easy target (byte 30 = 0x10 -> diff ~0.00024) so CPU finds a valid nonce fast. */
    memset(sl.target_le, 0, sizeof sl.target_le);
    sl.target_id     = 1u;
    sl.target_le[30] = 0x10u;
    sl_target_le_to_be(sl.target_le, sl.target_be);
    sl.has_target = 1;
    sl.difficulty = sl_target_to_diff(sl.target_le);

    publish_active_pool(0);
    g_stratum.pipe = &pipe;
    g_stratum.sl_t = &g_mock_sl;
    g_stratum.sl_c = &sl;

    uint8_t tv3_wire[512];
    int     tv3_len = hex_decode_str(tv3_wire, sizeof tv3_wire, TV3_MINING_JOB);
    assert(tv3_len == 296);
    sl_msg job_msg;
    assert(sl_decode_frame(tv3_wire, (size_t)tv3_len, &job_msg) == SL_DECODE_OK);
    assert(job_msg.tag == SL_TAG_MINING_JOB);

    /* 1. Fail-closed guard: unallocatedSats > 0 without payout_address MUST NOT hash. */
    core_session_ctx bad_ctx = {
        .pipe           = &pipe,
        .user           = "avalon01",
        .payout_address = "",
        .graffiti       = "/Avalon/",
        .start_ms       = now_ms(),
    };
    sl_event job_ev = { .type = SL_EV_MINING_JOB, .job = &job_msg.u.job };
    assert(on_sl_event(&bad_ctx, &sl, &job_ev) == 0);
    assert(g_tmpl_n == 0);
    assert(log_find("refusing to hash") != NULL);

    /* 2. Valid payout_address + graffiti dispatches MSG_ASIC_JOB cleanly. */
    core_session_ctx ctx = {
        .pipe           = &pipe,
        .user           = "avalon01",
        .payout_address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        .graffiti       = "/Avalon/",
        .start_ms       = now_ms(),
    };
    assert(on_sl_event(&ctx, &sl, &job_ev) == 0);
    assert(g_tmpl_n == 1);
    assert(ctx.got_job == 1);
    assert(g_tmpl.seq == 1);
    assert(g_tmpl.xnonce2_size == 4);
    assert(strcmp(g_tmpl.xnonce1, "01020304") == 0);
    assert(strcmp(g_tmpl.mask, "1fffffe0") == 0);

    /* 3. Solve a real nonce against g_tmpl and feed it through nonce_cb() -> SubmitShare! */
    mc_job cj = {
        .version      = g_tmpl.version,
        .prevhash     = g_tmpl.prevhash,
        .coinb1       = g_tmpl.coinb1,
        .coinb2       = g_tmpl.coinb2,
        .merkle       = g_tmpl.merkle,
        .nbits        = g_tmpl.nbits,
        .ntime        = g_tmpl.ntime,
        .xnonce1      = g_tmpl.xnonce1,
        .xnonce2      = "00000007",
        .nonce        = "00000000",
        .version_bits = "00002000",
        .mask         = g_tmpl.mask,
    };
    uint8_t tmpl_hdr[80], mroot[32], hdr[80], h_be[32];
    assert(mc_header_tmpl(&cj, tmpl_hdr) == 0);
    assert(mc_merkle_root(&cj, mroot) == 0);

    uint32_t solved_nonce = 0;
    int      found        = 0;
    uint32_t base_ntime   = (uint32_t)strtoul(g_tmpl.ntime, NULL, 16);
    uint32_t job_mask     = (uint32_t)strtoul(g_tmpl.mask, NULL, 16);
    for (uint32_t n = 0; n < 1000000u; n++) {
        mc_header_apply(hdr, tmpl_hdr, mroot, base_ntime + 2u, n, 0x00002000u, job_mask);
        mc_header_hash(hdr, h_be);
        if (sl_hash_meets_target_be(h_be, sl.target_be)) {
            solved_nonce = n;
            found        = 1;
            break;
        }
    }
    assert(found == 1);

    avalon_nonce_out no;
    memset(&no, 0, sizeof no);
    no.valid   = 1;
    no.job_id  = g_tmpl.seq;
    no.nonce2  = 7u;
    no.ntime   = 2u;
    no.nonce   = __builtin_bswap32(solved_nonce);
    no.version = __builtin_bswap32(0x20002000u);
    nonce_cb(MSG_ASIC_NONCE, &no, (int)sizeof no);

    assert(g_sent_n == 1);
    assert(g_sent_lens[0] >= 80u);
    /* Verify SubmitShare self-framed header, discriminant=3, targetId=1, jobId=101, nonce, version=0x20002000 */
    const uint8_t *p = g_sent_frames[0];
    assert(p[16] == SL_TAG_SUBMIT_SHARE);
    uint8_t  sid     = p[32];
    uint8_t  tid     = p[33];
    uint16_t vout_n  = (uint16_t)(p[34] | (p[35] << 8));
    uint32_t jid     = rd_le32_test(p + 36);
    uint32_t s_nonce = rd_le32_test(p + 40);
    uint32_t s_ntime = rd_le32_test(p + 44);
    uint32_t s_ver   = rd_le32_test(p + 48);
    uint32_t s_wu    = rd_le32_test(p + 52);
    assert(tid == 1u);
    assert(vout_n == 1u);
    assert(jid == 101u);
    assert(s_nonce == solved_nonce);
    assert(s_ntime == base_ntime + 2u);
    assert(s_ver == 0x20002000u);
    assert(s_wu > 0u);
    assert(sl.inflight_count == 1u);

    /* 4. Duplicate nonce MUST be dropped without sending a second SubmitShare. */
    nonce_cb(MSG_ASIC_NONCE, &no, (int)sizeof no);
    assert(g_sent_n == 1);
    assert(pipe.dups == 1u);

    /* 5. ShareResponse (accepted + blockFound=1) updates pool stats and logs BLOCK FOUND. */
    double   sdiff = 0.0;
    int      match = sl_inflight_match(&sl, 101u, sid, &sdiff);
    assert(match == 1);
    sl_event resp_ev = {
        .type          = SL_EV_SHARE_RESPONSE,
        .share_id      = sid,
        .job_id        = 101u,
        .share_status  = SL_SHARE_ACCEPTED,
        .block_found   = 1u,
        .share_matched = 1,
        .share_diff    = sdiff,
    };
    assert(on_sl_event(&ctx, &sl, &resp_ev) == 0);
    assert(g_pool_st[0].acc == 1u);
    assert(log_find("BLOCK FOUND") != NULL);

    /* 6. Mid-session SetTarget updates active ring target and target_id, and re-pushes MSG_ASIC_JOB. */
    sl.target_id     = 2u;
    sl.target_le[30] = 0x08u;
    sl_target_le_to_be(sl.target_le, sl.target_be);
    sl.difficulty     = sl_target_to_diff(sl.target_le);
    sl_event tgt_ev   = { .type = SL_EV_SET_TARGET };
    assert(on_sl_event(&ctx, &sl, &tgt_ev) == 0);
    assert(g_tmpl_n == 2);
    assert(g_ring[1 % JOB_RING].sl_target_id == 2u);
    assert(memcmp(g_ring[1 % JOB_RING].sl_target_be, sl.target_be, 32u) == 0);

    /* 7. New prevHash advances g_dead_seq and retires nonces from the superseded job. */
    uint8_t new_prev[32];
    memcpy(new_prev, job_msg.u.job.prev_hash.ptr, 32u);
    new_prev[0] ^= 0xFFu;
    job_msg.u.job.job_id        = 102u;
    job_msg.u.job.prev_hash.ptr = new_prev;
    assert(on_sl_event(&ctx, &sl, &job_ev) == 0);
    assert(g_tmpl_n == 3);
    assert(g_tmpl.seq == 2u);
    assert(g_dead_seq == 1u);

    uint32_t retired_before = g_nst.retired;
    nonce_cb(MSG_ASIC_NONCE, &no, (int)sizeof no);
    assert(g_sent_n == 1);
    assert(g_nst.retired == retired_before + 1u);

    printf("test_core_sl_session: all end-to-end core_miner Stratum Local tests passed\n");
    return 0;
}
