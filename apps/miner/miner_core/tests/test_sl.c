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

#include "hex.h"
#include "osif.h"
#include "sha256.h"
#include "sl_net.h"
#include "sl_proto.h"
#include "work.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Stub osif_log for standalone unit test. */
void osif_log(osif_loglvl_t lvl, const char *fmt, ...)
{
    (void)lvl;
    (void)fmt;
}

/* Canonical wire test vectors from spec/bip-stratum-local/test-vectors.md (v0.3.0 self-framed) */
static const char TV1_REGISTER_REQ[] =
        "00000000090000000000000001000100000000000000000000000000"
        "010002000088526a740000000500000032000000050000006a00000061786530"
        "3100000042697461786520556c74726100000000";

static const char TV2_REGISTER_RESP[] =
        "000000000b0000000000000001000100010000000000000000000000"
        "0100040000000000f9beb4d90d0000003a0000000d000000320000000d000000"
        "220000000000000000000000706f6f6c30310000726561647900000001020304"
        "00000000";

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

static const char TV4_SUBMIT_SHARE_SERVER_PAYOUT[] =
        "000000000a0000000000000001000100030000000000000000000000"
        "030003005301000065000000785634120af1536500200020e801000009000000"
        "42000000000000000000000000000000000000000102030400000201";

static const char TV5_SUBMIT_SHARE_MINER_PAYOUT[] =
        "00000000100000000000000001000100030000000000000000000000"
        "030003005401010065000000795634120af15365002000208402000009000000"
        "42000000090000002a0000000900000012010000010203040000020161786530"
        "31000000a04f9b15000000001976a91411111111111111111111111111111111"
        "1111111188ac000000000000";

static const char TV6_SHARE_RESP[] =
        "00000000050000000000000001000100040000000000000000000000"
        "0100010054000000650000000000000000000000";

static const char TV7_SET_TARGET[] =
        "0000000009000000000000000100010005000000000000000000000001000100"
        "0100000000000000010000000201000000000000000000000000000000000000"
        "00000000000000000000000000000100";

static void test_url_parsing(void)
{
    char host[128];
    int  port = 0;

    assert(sl_is_url("stratum-local://192.168.1.10:3332") == 1);
    assert(sl_is_tls_url("stratum-local://192.168.1.10:3332") == 0);
    assert(sl_is_url("stratum-local+tls://node.local") == 1);
    assert(sl_is_tls_url("stratum-local+tls://node.local") == 1);
    assert(sl_is_url("stratum-local://node.local") == 1);
    assert(sl_is_url("stratum+tcp://pool.example.com:3333") == 0);
    assert(sl_is_url(NULL) == 0);

    assert(sl_parse_url("stratum-local+tls://node.local", host, sizeof host, &port) == 0);
    assert(strcmp(host, "node.local") == 0 && port == SL_DEFAULT_TLS_PORT);

    assert(sl_parse_url("stratum-local+tls://node.local:5332", host, sizeof host, &port) == 0);
    assert(strcmp(host, "node.local") == 0 && port == 5332);

    assert(sl_parse_url("stratum-local://192.168.1.10:3332", host, sizeof host, &port) == 0);
    assert(strcmp(host, "192.168.1.10") == 0 && port == 3332);

    assert(sl_parse_url("stratum-local://node.local", host, sizeof host, &port) == 0);
    assert(strcmp(host, "node.local") == 0 && port == SL_DEFAULT_PORT);

    assert(sl_parse_url("stratum-local://[::1]:4332", host, sizeof host, &port) == 0);
    assert(strcmp(host, "::1") == 0 && port == 4332);

    assert(sl_parse_url("stratum-local://[::1]", host, sizeof host, &port) == 0);
    assert(strcmp(host, "::1") == 0 && port == SL_DEFAULT_PORT);

    char payout[128], graffiti[64];
    assert(sl_parse_url_ex(
                   "stratum-local://pi-bitcoin:3332?payout=bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4&graffiti=/Avalon/",
                   host, sizeof host, &port, payout, sizeof payout, graffiti, sizeof graffiti) == 0);
    assert(strcmp(host, "pi-bitcoin") == 0 && port == 3332);
    assert(strcmp(payout, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") == 0);
    assert(strcmp(graffiti, "/Avalon/") == 0);

    assert(sl_parse_url("stratum-local://", host, sizeof host, &port) == -1);
    assert(sl_parse_url("stratum-local://host:0", host, sizeof host, &port) == -1);
    assert(sl_parse_url("stratum-local://host:70000", host, sizeof host, &port) == -1);
    assert(sl_parse_url("stratum+tcp://host:3333", host, sizeof host, &port) == -1);
}

static void test_tv1_register_req(void)
{
    uint8_t exp[128], got[128];
    int     elen = hex_decode_str(exp, sizeof exp, TV1_REGISTER_REQ);
    assert(elen == 80);

    int glen = sl_encode_register_req(got, sizeof got, "axe01", "Bitaxe Ultra", 500000000000ULL);
    assert(glen == elen);
    assert(memcmp(got, exp, (size_t)elen) == 0);
}

static void test_tv2_register_resp(void)
{
    uint8_t wire[128];
    int     wlen = hex_decode_str(wire, sizeof wire, TV2_REGISTER_RESP);
    assert(wlen == 96);

    sl_msg msg;
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_OK);
    assert(msg.tag == SL_TAG_REGISTER_RESP);
    assert(msg.u.reg_resp.status == SL_REG_ACCEPTED);
    assert(msg.u.reg_resp.network_magic == SL_MAGIC_MAINNET);
    assert(msg.u.reg_resp.server_identity.len == 6);
    assert(memcmp(msg.u.reg_resp.server_identity.ptr, "pool01", 6) == 0);
    assert(msg.u.reg_resp.server_agent.len == 5);
    assert(memcmp(msg.u.reg_resp.server_agent.ptr, "ready", 5) == 0);
    assert(msg.u.reg_resp.session_extranonce.len == 4);
    const uint8_t exp_xn[4] = { 0x01, 0x02, 0x03, 0x04 };
    assert(memcmp(msg.u.reg_resp.session_extranonce.ptr, exp_xn, 4) == 0);
    assert(msg.u.reg_resp.reject_reason.len == 0);
}

static void test_tv3_mining_job_and_e2e_derivation(void)
{
    uint8_t wire[512];
    int     wlen = hex_decode_str(wire, sizeof wire, TV3_MINING_JOB);
    assert(wlen == 296);

    sl_msg msg;
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_OK);
    assert(msg.tag == SL_TAG_MINING_JOB);

    const sl_mining_job *j = &msg.u.job;
    assert(j->job_id == 101u);
    assert(j->version_rolling_mask == 0x1fffffe0u);
    assert(j->coinbase_version == 2u);
    assert(j->coinbase_sequence == 0xFFFFFFFFu);
    assert(j->coinbase_locktime == 0u);
    assert(j->template_vout_count == 1u);
    assert(j->tx_count == 4u);
    assert(j->version == 0x20000000u);
    assert(j->ntime == 1700000000u);
    assert(j->nbits == 0x17058a97u);
    assert(j->height == 840000u);
    assert(j->total_sats == 362500000ULL);
    assert(j->unallocated_sats == 362500000ULL);
    assert(j->coinbase_weight_budget == 8000u);
    assert(j->graffiti_budget == 32u);
    assert(j->script_sig_len == 0u);
    assert(j->script_sig_head.len == 7u);
    assert(j->template_graffiti.len == 0u);
    assert(j->script_sig_tail.len == 0u);
    assert(j->template_vouts.len == 47u);
    assert(j->merkle_path.len == 64u);
    assert(j->prev_hash.len == 32u);
    assert(sl_validate_job(j) == 0);

    /* Section 8.1: Server-managed payout derivation through Canaan's mc_build_header(). */
    const uint8_t session_xn[4] = { 0x01, 0x02, 0x03, 0x04 };
    sl_job_meta   meta;
    char          cb1[1024], cb2[1024], merkle[1024];
    assert(sl_build_job_parts(j, session_xn, sizeof session_xn, NULL, 0, NULL, 0, 0, 0u, &meta, cb1,
                   sizeof cb1, cb2, sizeof cb2, merkle, sizeof merkle) == 0);
    assert(meta.xnonce2_size == 4);
    assert(meta.coinbase_weight_need == 488u); /* TV4 exact weight need */

    mc_job cj = {
        .version      = meta.version_hex,
        .prevhash     = meta.prevhash_sv1_hex,
        .coinb1       = cb1,
        .coinb2       = cb2,
        .merkle       = merkle,
        .nbits        = meta.nbits_hex,
        .ntime        = "6553f10a", /* 1700000010 */
        .xnonce1      = meta.xnonce1_hex,
        .xnonce2      = "00000201",
        .nonce        = "12345678",
        .version_bits = "00002000", /* rolled to 0x20002000 */
        .mask         = meta.mask_hex,
    };
    uint8_t hdr[80], mroot[32], pow_le[32];
    assert(mc_build_header(&cj, hdr, mroot) == 0);

    char mroot_hex[65], hdr_hex[161], pow_hex[65];
    hex_encode(mroot_hex, mroot, 32);
    hex_encode(hdr_hex, hdr, 80);
    sha256d(hdr, 80, pow_le);
    hex_encode(pow_hex, pow_le, 32);

    assert(strcmp(mroot_hex,
                   "97f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068884bda0d") == 0);
    assert(strcmp(hdr_hex,
                   "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000"
                   "0000000097f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068"
                   "884bda0d0af15365978a051778563412") == 0);
    assert(strcmp(pow_hex,
                   "e769ea5d9145517d97eb0d2747babba246c67c3e13c1b3d60a10862d2bb588fb") == 0);

    /* Section 8.2: Miner-managed payout derivation (with minerVouts and minerGraffiti). */
    uint8_t mvout[64];
    int     mvlen = hex_decode_str(mvout, sizeof mvout,
                "a04f9b15000000001976a914111111111111111111111111111111111111111188ac");
    assert(mvlen == 34);
    assert(sl_build_job_parts(j, session_xn, sizeof session_xn, (const uint8_t *)"axe01", 5, mvout,
                   (size_t)mvlen, 1, 0u, &meta, cb1, sizeof cb1, cb2, sizeof cb2, merkle,
                   sizeof merkle) == 0);
    assert(meta.coinbase_weight_need == 644u); /* TV5 exact weight need */

    cj.coinb1 = cb1;
    cj.coinb2 = cb2;
    cj.nonce  = "12345679";
    assert(mc_build_header(&cj, hdr, mroot) == 0);
    hex_encode(mroot_hex, mroot, 32);
    sha256d(hdr, 80, pow_le);
    hex_encode(pow_hex, pow_le, 32);

    assert(strcmp(mroot_hex,
                   "a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a4631b503724") == 0);
    assert(strcmp(pow_hex,
                   "20f9a0a5664ccc83d9498be69d46c1d4cc2235c43dff5541194156eab6e270fb") == 0);
}

static void test_tv4_tv5_submit_share(void)
{
    const uint8_t xn[8] = { 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01 };
    uint8_t       exp[256], got[256];

    /* TV4: Server-managed payouts */
    int elen = hex_decode_str(exp, sizeof exp, TV4_SUBMIT_SHARE_SERVER_PAYOUT);
    assert(elen == 88);
    sl_submit_share s4 = {
        .share_id             = 83,
        .target_id            = 1,
        .job_id               = 101,
        .nonce                = 0x12345678u,
        .ntime                = 1700000010u,
        .version              = 0x20002000u,
        .miner_extranonce     = xn,
        .miner_extranonce_len = sizeof xn,
        .coinbase_weight_need = 488u,
    };
    int glen = sl_encode_submit_share(got, sizeof got, &s4);
    assert(glen == elen);
    assert(memcmp(got, exp, (size_t)elen) == 0);

    /* TV5: Miner-managed payouts */
    elen = hex_decode_str(exp, sizeof exp, TV5_SUBMIT_SHARE_MINER_PAYOUT);
    assert(elen == 136);
    uint8_t mvout[64];
    int     mvlen = hex_decode_str(mvout, sizeof mvout,
                "a04f9b15000000001976a914111111111111111111111111111111111111111188ac");
    assert(mvlen == 34);
    sl_submit_share s5 = {
        .share_id             = 84,
        .target_id            = 1,
        .job_id               = 101,
        .nonce                = 0x12345679u,
        .ntime                = 1700000010u,
        .version              = 0x20002000u,
        .miner_extranonce     = xn,
        .miner_extranonce_len = sizeof xn,
        .miner_graffiti       = (const uint8_t *)"axe01",
        .miner_graffiti_len   = 5,
        .miner_vout_count     = 1,
        .miner_vouts          = mvout,
        .miner_vouts_len      = (size_t)mvlen,
        .coinbase_weight_need = 644u,
    };
    glen = sl_encode_submit_share(got, sizeof got, &s5);
    assert(glen == elen);
    assert(memcmp(got, exp, (size_t)elen) == 0);
}

static void test_tv6_tv7_responses(void)
{
    uint8_t wire[128];
    sl_msg  msg;

    int wlen = hex_decode_str(wire, sizeof wire, TV6_SHARE_RESP);
    assert(wlen == 48);
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_OK);
    assert(msg.tag == SL_TAG_SHARE_RESP);
    assert(msg.u.share_resp.share_id == 84u);
    assert(msg.u.share_resp.job_id == 101u);
    assert(msg.u.share_resp.status == SL_SHARE_ACCEPTED);
    assert(msg.u.share_resp.block_found == 0u);
    assert(msg.u.share_resp.reason.len == 0u);

    wlen = hex_decode_str(wire, sizeof wire, TV7_SET_TARGET);
    assert(wlen == 80);
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_OK);
    assert(msg.tag == SL_TAG_SET_TARGET);
    assert(msg.u.set_target.target_id == 1u);
    assert(msg.u.set_target.target_le[30] == 0x01u);

    uint8_t tbe[32];
    sl_target_le_to_be(msg.u.set_target.target_le, tbe);
    assert(tbe[1] == 0x01u);
    assert(sl_target_to_diff(msg.u.set_target.target_le) > 0.0);
}

static void test_negative_and_evolution(void)
{
    uint8_t wire[128];
    sl_msg  msg;

    /* Unknown union tag (e.g. 99) MUST return SL_DECODE_UNKNOWN_TAG for forward compatibility. */
    int wlen = hex_decode_str(wire, sizeof wire, TV6_SHARE_RESP);
    assert(wlen == 48);
    wire[16] = 99; /* StratumMessage union discriminant */
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_UNKNOWN_TAG);

    /* Multi-segment stream header MUST be rejected. */
    wlen = hex_decode_str(wire, sizeof wire, TV6_SHARE_RESP);
    wire[0] = 1; /* num_segs - 1 = 1 (2 segments) */
    assert(sl_decode_frame(wire, (size_t)wlen, &msg) == SL_DECODE_ERR);

    /* Inflights: alloc, match, mismatch, clear. */
    sl_client c;
    sl_client_init(&c);
    uint8_t sid = 0;
    assert(sl_inflight_alloc(&c, 101, 4096.0, &sid) == 0);
    assert(c.inflight_count == 1);
    assert(sl_inflight_match(&c, 102, sid, NULL) == 0); /* wrong job_id */
    double d = 0.0;
    assert(sl_inflight_match(&c, 101, sid, &d) == 1 && d == 4096.0);
    assert(c.inflight_count == 0);

    assert(sl_inflight_alloc(&c, 200, 128.0, &sid) == 0);
    double dstale = 0.0;
    assert(sl_inflight_clear(&c, &dstale) == 1 && dstale == 128.0 && c.stale == 1);
}

/* Loopback mock Stratum Local server to test sl_tcp_connect + sl_session_run end-to-end. */
typedef struct {
    int listen_fd;
    int got_reg;
    int got_submit;
} mock_sl_srv;

static int write_all(int fd, const uint8_t *buf, size_t n)
{
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, buf + sent, n - sent, 0);
        if (w <= 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int read_all(int fd, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static void *mock_server_thread(void *arg)
{
    mock_sl_srv *srv = arg;
    int          cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0)
        return NULL;

    uint8_t body[512];
    if (read_all(cfd, body, 8) == 0) {
        uint32_t seg0_words = (uint32_t)body[4] | ((uint32_t)body[5] << 8) |
                ((uint32_t)body[6] << 16) | ((uint32_t)body[7] << 24);
        size_t len = 8u + (size_t)seg0_words * 8u;
        if (len <= sizeof body && read_all(cfd, body + 8, len - 8u) == 0) {
            /* Expect RegisterRequest (tag 0). */
            if (len >= 24 && body[16] == SL_TAG_REGISTER_REQ)
                srv->got_reg = 1;
        }
    }

    uint8_t tv2[128], tv7[128], tv3[512], tv6[128];
    int     l2 = hex_decode_str(tv2, sizeof tv2, TV2_REGISTER_RESP);
    int     l7 = hex_decode_str(tv7, sizeof tv7, TV7_SET_TARGET);
    int     l3 = hex_decode_str(tv3, sizeof tv3, TV3_MINING_JOB);
    int     l6 = hex_decode_str(tv6, sizeof tv6, TV6_SHARE_RESP);
    /* Adjust TV6 shareId to 0 (the first shareId allocated by sl_client). */
    tv6[32] = 0;

    write_all(cfd, tv2, (size_t)l2);
    write_all(cfd, tv7, (size_t)l7);
    write_all(cfd, tv3, (size_t)l3);

    if (read_all(cfd, body, 8) == 0) {
        uint32_t seg0_words = (uint32_t)body[4] | ((uint32_t)body[5] << 8) |
                ((uint32_t)body[6] << 16) | ((uint32_t)body[7] << 24);
        size_t len = 8u + (size_t)seg0_words * 8u;
        if (len <= sizeof body && read_all(cfd, body + 8, len - 8u) == 0) {
            if (len >= 40 && body[16] == SL_TAG_SUBMIT_SHARE && body[33] == 1u) {
                srv->got_submit = 1;
                write_all(cfd, tv6, (size_t)l6);
            }
        }
    }

    close(cfd);
    return NULL;
}

typedef struct {
    sl_transport *t;
    int           got_reg;
    int           got_target;
    int           got_job;
    int           got_resp;
} loopback_ctx;

static int loopback_on_event(void *ctx_, sl_client *c, const sl_event *ev)
{
    loopback_ctx *ctx = ctx_;
    switch (ev->type) {
    case SL_EV_REGISTERED:
        ctx->got_reg = 1;
        return 0;
    case SL_EV_SET_TARGET:
        ctx->got_target = 1;
        return 0;
    case SL_EV_MINING_JOB: {
        ctx->got_job = 1;
        uint8_t sid  = 0;
        assert(sl_inflight_alloc(c, ev->job->job_id, c->difficulty, &sid) == 0);
        uint8_t xn[8] = { 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x02, 0x01 };
        sl_submit_share sub = {
            .share_id             = sid,
            .target_id            = c->target_id,
            .job_id               = ev->job->job_id,
            .nonce                = 0x12345678u,
            .ntime                = ev->job->ntime,
            .version              = ev->job->version,
            .miner_extranonce     = xn,
            .miner_extranonce_len = sizeof xn,
            .coinbase_weight_need = 488u,
        };
        uint8_t frame[256];
        int     flen = sl_encode_submit_share(frame, sizeof frame, &sub);
        assert(flen > 0);
        assert(ctx->t->send_frame(ctx->t->io, frame, (size_t)flen) == 0);
        return 0;
    }
    case SL_EV_SHARE_RESPONSE:
        assert(ev->share_status == SL_SHARE_ACCEPTED);
        assert(ev->share_matched == 1);
        ctx->got_resp = 1;
        return 1; /* stop session cleanly */
    default:
        return 0;
    }
}

static void test_loopback_session(void)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0);
    assert(listen(lfd, 1) == 0);

    socklen_t slen = sizeof sa;
    assert(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
    int port = ntohs(sa.sin_port);

    mock_sl_srv srv = { .listen_fd = lfd };
    pthread_t   th;
    assert(pthread_create(&th, NULL, mock_server_thread, &srv) == 0);

    sl_transport t;
    assert(sl_tcp_connect(&t, "127.0.0.1", port) == STRATUM_CONNECT_OK);

    sl_client c;
    sl_client_init(&c);
    loopback_ctx ctx = { .t = &t };
    int          end = sl_session_run(&c, &t, "avalon01", "AvalonMiner/1.0", 4000000000000ULL,
                     loopback_on_event, &ctx);
    assert(end == STRATUM_END_STOPPED);
    assert(ctx.got_reg && ctx.got_target && ctx.got_job && ctx.got_resp);
    assert(c.accepted == 1 && c.inflight_count == 0);

    sl_tcp_close(&t);
    pthread_join(th, NULL);
    close(lfd);
    assert(srv.got_reg == 1 && srv.got_submit == 1);
}

static void test_addr_decoding(void)
{
    uint8_t spk[SL_MAX_SCRIPTPUBKEY];
    size_t  slen = 0;
    char    hex[140];

    /* BIP 173 P2WPKH mainnet: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 */
    assert(sl_addr_to_scriptpubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", spk, &slen) == 0);
    assert(slen == 22u);
    hex_encode(hex, spk, slen);
    assert(strcmp(hex, "0014751e76e8199196d454941c45d1b3a323f1433bd6") == 0);

    /* BIP 350 P2TR mainnet: bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 */
    assert(sl_addr_to_scriptpubkey(
                   "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", spk, &slen) ==
            0);
    assert(slen == 34u);
    assert(spk[0] == 0x51u && spk[1] == 0x20u);

    /* Legacy P2PKH mainnet: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa (Satoshi genesis) */
    assert(sl_addr_to_scriptpubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", spk, &slen) == 0);
    assert(slen == 25u);
    hex_encode(hex, spk, slen);
    assert(strcmp(hex, "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac") == 0);

    /* P2SH mainnet: 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy */
    assert(sl_addr_to_scriptpubkey("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", spk, &slen) == 0);
    assert(slen == 23u);
    assert(spk[0] == 0xa9u && spk[1] == 0x14u && spk[22] == 0x87u);

    /* Build serialized TxOut */
    uint8_t txout[SL_MAX_MINER_VOUT];
    size_t  tlen = sl_build_txout(txout, sizeof txout, 546ULL, spk, slen);
    assert(tlen == 8u + 1u + 23u);
    assert(txout[0] == 0x22u && txout[1] == 0x02u); /* 546 = 0x0222 LE */

    /* Invalid addresses */
    assert(sl_addr_to_scriptpubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", spk, &slen) == -1);
    assert(sl_addr_to_scriptpubkey("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", spk, &slen) == -1);
    assert(sl_addr_to_scriptpubkey("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", spk, &slen) == -1);
    assert(sl_addr_to_scriptpubkey("not-an-address", spk, &slen) == -1);
}

typedef struct {
    int      listen_fd;
    SSL_CTX *ssl_ctx;
    int      got_reg;
    int      got_submit;
} mock_tls_srv;

static int ssl_write_all(SSL *ssl, const uint8_t *buf, size_t n)
{
    size_t sent = 0;
    while (sent < n) {
        int w = SSL_write(ssl, buf + sent, (int)(n - sent));
        if (w <= 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int ssl_read_all(SSL *ssl, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = SSL_read(ssl, buf + got, (int)(n - got));
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static void *mock_tls_server_thread(void *arg)
{
    mock_tls_srv *srv = arg;
    int           cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0)
        return NULL;

    SSL *ssl = SSL_new(srv->ssl_ctx);
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(cfd);
        return NULL;
    }

    uint8_t body[512];
    if (ssl_read_all(ssl, body, 8) == 0) {
        uint32_t seg0_words = (uint32_t)body[4] | ((uint32_t)body[5] << 8) |
                ((uint32_t)body[6] << 16) | ((uint32_t)body[7] << 24);
        size_t len = 8u + (size_t)seg0_words * 8u;
        if (len <= sizeof body && ssl_read_all(ssl, body + 8, len - 8u) == 0) {
            if (len >= 24 && body[16] == SL_TAG_REGISTER_REQ)
                srv->got_reg = 1;
        }
    }

    uint8_t tv2[128], tv7[128], tv3[512], tv6[128];
    int     l2 = hex_decode_str(tv2, sizeof tv2, TV2_REGISTER_RESP);
    int     l7 = hex_decode_str(tv7, sizeof tv7, TV7_SET_TARGET);
    int     l3 = hex_decode_str(tv3, sizeof tv3, TV3_MINING_JOB);
    int     l6 = hex_decode_str(tv6, sizeof tv6, TV6_SHARE_RESP);
    tv6[32] = 0;

    ssl_write_all(ssl, tv2, (size_t)l2);
    ssl_write_all(ssl, tv7, (size_t)l7);
    ssl_write_all(ssl, tv3, (size_t)l3);

    if (ssl_read_all(ssl, body, 8) == 0) {
        uint32_t seg0_words = (uint32_t)body[4] | ((uint32_t)body[5] << 8) |
                ((uint32_t)body[6] << 16) | ((uint32_t)body[7] << 24);
        size_t len = 8u + (size_t)seg0_words * 8u;
        if (len <= sizeof body && ssl_read_all(ssl, body + 8, len - 8u) == 0) {
            if (len >= 40 && body[16] == SL_TAG_SUBMIT_SHARE && body[33] == 1u) {
                srv->got_submit = 1;
                ssl_write_all(ssl, tv6, (size_t)l6);
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
    return NULL;
}

static void generate_test_cert(const char *cert_path, const char *key_path)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    assert(pkey != NULL);

    X509 *x = X509_new();
    assert(x != NULL);
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), -60);
    X509_gmtime_adj(X509_get_notAfter(x), 3600);
    X509_set_pubkey(x, pkey);

    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"127.0.0.1", -1,
            -1, 0);
    X509_set_issuer_name(x, name);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, x, x, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name, "IP:127.0.0.1");
    assert(ext != NULL);
    X509_add_ext(x, ext, -1);
    X509_EXTENSION_free(ext);

    assert(X509_sign(x, pkey, EVP_sha256()) > 0);

    FILE *fc = fopen(cert_path, "wb");
    assert(fc != NULL);
    assert(PEM_write_X509(fc, x) == 1);
    fclose(fc);

    FILE *fk = fopen(key_path, "wb");
    assert(fk != NULL);
    assert(PEM_write_PrivateKey(fk, pkey, NULL, NULL, 0, NULL, NULL) == 1);
    fclose(fk);

    X509_free(x);
    EVP_PKEY_free(pkey);
}

static void test_loopback_tls_session(void)
{
    char cert_path[64], key_path[64];
    snprintf(cert_path, sizeof cert_path, "/tmp/test_sl_cert_%d.pem", (int)getpid());
    snprintf(key_path, sizeof key_path, "/tmp/test_sl_key_%d.pem", (int)getpid());
    generate_test_cert(cert_path, key_path);

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    assert(sctx != NULL);
    assert(SSL_CTX_use_certificate_file(sctx, cert_path, SSL_FILETYPE_PEM) == 1);
    assert(SSL_CTX_use_PrivateKey_file(sctx, key_path, SSL_FILETYPE_PEM) == 1);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0);
    assert(listen(lfd, 2) == 0);

    socklen_t slen = sizeof sa;
    assert(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
    int port = ntohs(sa.sin_port);

    /* 1. Verified TLS session succeeds when server cert matches CA & IP SAN. */
    mock_tls_srv srv = { .listen_fd = lfd, .ssl_ctx = sctx };
    pthread_t    th;
    assert(pthread_create(&th, NULL, mock_tls_server_thread, &srv) == 0);

    sl_transport t;
    assert(sl_tls_connect(&t, "127.0.0.1", port, cert_path) == STRATUM_CONNECT_OK);

    sl_client c;
    sl_client_init(&c);
    loopback_ctx ctx = { .t = &t };
    int          end = sl_session_run(&c, &t, "avalon-tls", "AvalonMiner/1.0", 4000000000000ULL,
                     loopback_on_event, &ctx);
    assert(end == STRATUM_END_STOPPED);
    assert(ctx.got_reg && ctx.got_target && ctx.got_job && ctx.got_resp);
    assert(c.accepted == 1 && c.inflight_count == 0);

    sl_tcp_close(&t);
    pthread_join(th, NULL);
    assert(srv.got_reg == 1 && srv.got_submit == 1);

    /* 2. Fail-closed: untrusted self-signed cert MUST fail when using default system CAs. */
    mock_tls_srv srv2 = { .listen_fd = lfd, .ssl_ctx = sctx };
    assert(pthread_create(&th, NULL, mock_tls_server_thread, &srv2) == 0);
    sl_transport t2;
    assert(sl_tls_connect(&t2, "127.0.0.1", port, NULL) == STRATUM_CONNECT_ERR);
    pthread_join(th, NULL);

    close(lfd);
    SSL_CTX_free(sctx);
    unlink(cert_path);
    unlink(key_path);
}

int main(void)
{
    test_url_parsing();
    test_addr_decoding();
    test_tv1_register_req();
    test_tv2_register_resp();
    test_tv3_mining_job_and_e2e_derivation();
    test_tv4_tv5_submit_share();
    test_tv6_tv7_responses();
    test_negative_and_evolution();
    test_loopback_session();
    test_loopback_tls_session();
    printf("test_sl: all Stratum Local protocol, TLS & session tests passed\n");
    return 0;
}
