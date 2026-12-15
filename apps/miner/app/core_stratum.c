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

#include "core_internal.h"
#include "fault_report.h"
#include "work.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHA256_BLOCK_BYTES 64
#define NONCE2_SIZE_MIN    3   /* minimum extranonce2 size, bytes */
#define POOL_TRACE_MAX     512 /* longest pool line traced in full, bytes */

typedef struct {
    mc_pipeline *pipe;
    const char  *user;
    const char  *payout_address;
    const char  *graffiti;
    uint64_t     start_ms; /* connect time, ms */
    int          got_job;  /* a job of the session reached the ASICs */
} core_session_ctx;

static uint32_t g_version_mask;
static uint32_t g_ping_win[3];    /* last three submit round trips, ms */
static int      g_netfail_index;  /* current pair index into g_netfail_time */
static char     g_diff[32] = "1"; /* pool difficulty, text */
static int      g_pending_clean;  /* a clean_jobs notify is pending */
static char     g_sess_prevhash[sizeof((job_tmpl *)0)->prevhash]; /* session's last prevhash, hex */
static _Atomic uint64_t g_job_at_ms;                              /* last job arrival time, ms */
_Thread_local int       g_trace_quiet; /* pool_trace() ignores this thread's lines */

static int core_pool_active(void)
{
    pthread_mutex_lock(&g_pools_lock);
    int pa = g_pool_active;
    pthread_mutex_unlock(&g_pools_lock);
    return pa;
}

static void diff_suffix(double v, char *out, size_t cap)
{
    static const char *sfx[] = { "", "K", "M", "G", "T", "P", "E" }; /* SI suffixes */
    uint64_t           val   = v > 0 ? (uint64_t)(v + 0.5) : 0;
    int                i     = 0;
    double             d     = (double)val;
    while (d >= 1000.0 && i < 6) {
        d /= 1000.0;
        i++;
    }
    if (i == 0)
        snprintf(out, cap, "%u", (unsigned)d);
    else
        snprintf(out, cap, "%.3g%s", d, sfx[i]);
}

void pool_trace(int tx, const char *line)
{
    if (g_trace_quiet)
        return;
    size_t n = strlen(line);
    if (tx && strstr(line, "\"method\":\"mining.authorize\""))
        osif_log(OSIF_LOG_DBG, "pool >> mining.authorize");
    else if (n <= POOL_TRACE_MAX)
        osif_log(OSIF_LOG_DBG, "pool %s %s", tx ? ">>" : "<<", line);
    else
        osif_log(OSIF_LOG_DBG, "pool %s %.*s...(%zu bytes)", tx ? ">>" : "<<", POOL_TRACE_MAX, line,
                n);

    int pj = core_pool_active();
    if (pj >= 0 && pj < POOL_VALID_NUM) {
        pthread_mutex_lock(&g_stats_lock);
        if (tx) {
            g_pool_st[pj].txcnt++;
            g_pool_st[pj].txbytes += (uint32_t)n + 1;
        } else {
            g_pool_st[pj].rxcnt++;
            g_pool_st[pj].rxbytes += (uint32_t)n;
        }
        pthread_mutex_unlock(&g_stats_lock);
    }

    if (!tx)
        return;
    const char *m = strstr(line, "\"method\":\"");
    if (!m)
        return;
    m += 10;
    const char *e = strchr(m, '"');
    if (!e || e - m > 40 || !strncmp(m, "mining.submit", 13))
        return;
    osif_log(OSIF_LOG_DBG, "Send %.*s for stratum pool %d", (int)(e - m), m, pj);
}

static void session_drop(void)
{
    pthread_mutex_lock(&g_stratum.lock);
    g_stratum.have_job = 0;
    g_stratum.t        = NULL;
    g_stratum.sl_t     = NULL;
    g_stratum.sl_c     = NULL;
    snprintf(g_diff, sizeof g_diff, "1");
    g_dead_seq = g_job_seq;
    pthread_mutex_unlock(&g_stratum.lock);
    g_pending_clean    = 0;
    g_sess_prevhash[0] = '\0';
    pthread_mutex_lock(&g_stratum.send);
    pthread_mutex_unlock(&g_stratum.send);
    pthread_mutex_lock(&g_stats_lock);
    g_ping.inflight = 0;
    pthread_mutex_unlock(&g_stats_lock);
}

uint32_t job_gap_s(void)
{
    uint64_t at = atomic_load(&g_job_at_ms);

    return at ? (uint32_t)((now_ms() - at) / 1000u) : 0u;
}

static int job_fits(const sv1_client *c, int pa)
{
    const char *cb1     = c->job.coinb1 ? c->job.coinb1 : "";
    const char *cb2     = c->job.coinb2 ? c->job.coinb2 : "";
    size_t      n2off   = (strlen(cb1) + strlen(c->xnonce1)) / 2;
    size_t      cb_len  = n2off + (size_t)c->xnonce2_size + strlen(cb2) / 2;
    size_t      cb_tail = cb_len - (n2off - n2off % SHA256_BLOCK_BYTES) + SHA256_BLOCK_BYTES;
    size_t      mk_len  = 0;

    for (size_t i = 0; i < c->job.n_merkle; i++)
        mk_len += (i ? 1 : 0) + strlen(c->job.merkle[i]);
    if (cb_tail > MC_COINBASE_MAX) {
        osif_log(OSIF_LOG_ERR,
                "Pool %d job %s not sent to the ASICs: "
                "coinbase tail %zu bytes (max %d)",
                pa, c->job.job_id, cb_tail, MC_COINBASE_MAX);
        return 0;
    }
    if (strlen(cb1) >= MC_COINB_HEX_LEN) {
        osif_log(OSIF_LOG_ERR,
                "Pool %d job %s not sent to the ASICs: "
                "coinb1 %zu hex chars (max %d)",
                pa, c->job.job_id, strlen(cb1), MC_COINB_HEX_LEN - 1);
        return 0;
    }
    if (c->job.n_merkle > MC_MERKLES_MAX || mk_len >= MC_MERKLE_HEX_LEN) {
        osif_log(OSIF_LOG_ERR,
                "Pool %d job %s not sent to the ASICs: "
                "%zu merkle branches (max %d), merkle list %zu chars (max %d)",
                pa, c->job.job_id, c->job.n_merkle, MC_MERKLES_MAX, mk_len, MC_MERKLE_HEX_LEN - 1);
        return 0;
    }
    if (c->xnonce2_size < NONCE2_SIZE_MIN) {
        osif_log(OSIF_LOG_ERR,
                "Pool %d job %s not sent to the ASICs: "
                "nonce2 size %d (min %d)",
                pa, c->job.job_id, c->xnonce2_size, NONCE2_SIZE_MIN);
        return 0;
    }
    return 1;
}

static void on_authorized(int pa)
{
    osif_log(OSIF_LOG_INFO, "logged in to pool %d, mining", pa);
}

static void session_got_job(core_session_ctx *ctx, int pa)
{
    if (ctx->got_job)
        return;
    ctx->got_job = 1;
    pthread_mutex_lock(&g_stats_lock);
    if (pa >= 0 && pa < POOL_VALID_NUM)
        g_pool_st[pa].dead = 0;
    pthread_mutex_unlock(&g_stats_lock);
}

static uint32_t ping_sample(void)
{
    uint64_t rtt = now_ms() - g_ping.sent_ms;
    uint32_t sum = 0;
    int      cnt = 0;

    g_ping_win[2] = g_ping_win[1];
    g_ping_win[1] = g_ping_win[0];
    g_ping_win[0] = rtt > 60000 ? 0 : (uint32_t)rtt;
    for (int i = 0; i < 3; i++) {
        if (g_ping_win[i] == 0)
            break;
        sum += g_ping_win[i];
        cnt++;
    }
    if (cnt)
        g_ping.ms = sum / (uint32_t)cnt;
    g_ping.inflight = 0;
    return (uint32_t)(rtt / 1000u);
}

static void log_rejected(const sv1_event *ev, const submit_rec *sh, int found, const char *c_h32,
        const char *dd, const char *live_diff, int pa, const mc_tally *tally)
{
    char sub_at[24] = "?", in_flight[24] = "?";
    char c_job[16] = "?", c_age[16] = "?", c_n2[16] = "?";
    char c_nonce[16] = "?", c_roll[8] = "?";

    if (found >= 0) {
        snprintf(sub_at, sizeof sub_at, "%llu.%03llu", (unsigned long long)(sh->at_ms / 1000u),
                (unsigned long long)(sh->at_ms % 1000u));
        snprintf(in_flight, sizeof in_flight, "%llu", (unsigned long long)(now_ms() - sh->at_ms));
        snprintf(c_job, sizeof c_job, "%u", sh->seq);
        snprintf(c_age, sizeof c_age, "%u", sh->age);
        snprintf(c_n2, sizeof c_n2, "%u", sh->n2);
        snprintf(c_nonce, sizeof c_nonce, "%08x", sh->nonce);
        snprintf(c_roll, sizeof c_roll, "%u", sh->roll);
    }
    osif_log(OSIF_LOG_WARN,
            "Rejected %s Diff %s/%s ASC 0 pool %d (%s), "
            "%u accepted / %u rejected so far; code=%d id=%d job=%s "
            "age=%s sub=%s dt=%s n2=%s nonce=%s roll=%s jobdiff=%s%s",
            c_h32, dd, live_diff, pa, ev->err_msg[0] ? ev->err_msg : "no reason given",
            tally->accepted, tally->rejected, ev->err_code, ev->submit_id, c_job, c_age, sub_at,
            in_flight, c_n2, c_nonce, c_roll, found >= 0 ? sh->jdiff : "?",
            ev->submit_lost ? " untracked" : "");
}

static void on_submit_result(core_session_ctx *ctx, const sv1_event *ev, int pa)
{
    pthread_mutex_lock(&g_stratum.lock);
    mc_pipeline_on_result(ctx->pipe, ev->submit_accepted);
    mc_tally tally = ctx->pipe->tally;
    pthread_mutex_unlock(&g_stratum.lock);

    time_t     now   = time(NULL);
    int        found = -1;
    submit_rec sh    = { 0 };
    char       live_diff[32];
    snprintf(live_diff, sizeof live_diff, "%s", g_diff);
    pthread_mutex_lock(&g_stats_lock);
    if (ev->submit_id) {
        for (int i = 0; i < SUBMIT_LOG; i++) {
            if (g_sub[i].id == ev->submit_id) {
                found = i;
                sh    = g_sub[i];
                break;
            }
        }
    }
    double d = atof(found >= 0 ? sh.jdiff : live_diff);
    if (d <= 0)
        d = 1;
    if (pa >= 0 && pa < POOL_VALID_NUM) {
        if (ev->submit_accepted) {
            g_pool_st[pa].acc++;
            g_pool_st[pa].dacc += d;
            g_pool_st[pa].lsdiff = d;
            g_pool_st[pa].ltime  = (uint32_t)now;
        } else {
            g_pool_st[pa].rej++;
            g_pool_st[pa].drej += d;
        }
    }
    uint32_t lag = 0;
    if (g_ping.inflight && g_ping.sent_ms)
        lag = ping_sample();
    if (ev->submit_accepted)
        g_diff_acc += d;
    else
        g_diff_rej += d;
    pthread_mutex_unlock(&g_stats_lock);

    if (lag > 0)
        osif_log(OSIF_LOG_INFO, "pool %d took %u s to answer a share", pa, lag);

    char c_h32[16] = "?", dd[16] = "?";
    if (found >= 0) {
        snprintf(c_h32, sizeof c_h32, "%08x", sh.h32);
        diff_suffix(sh.sdiff, dd, sizeof dd);
    }

    if (!ev->submit_accepted)
        log_rejected(ev, &sh, found, c_h32, dd, live_diff, pa, &tally);
    else
        osif_log(OSIF_LOG_DBG,
                "Accepted %s Diff %s/%s ASC 0 pool %d%s, "
                "%u accepted / %u rejected so far",
                c_h32, dd, live_diff, pa, ev->submit_lost ? " untracked stratum share" : "",
                tally.accepted, tally.rejected);
}

static void merkle_join(const sv1_client *c, char *merkle, size_t cap)
{
    size_t m = 0;

    merkle[0] = '\0';
    for (size_t i = 0; i < c->job.n_merkle; i++) {
        int w = snprintf(merkle + m, cap - m, "%s%s", i ? "," : "", c->job.merkle[i]);
        if (w < 0 || (size_t)w >= cap - m)
            break;
        m += (size_t)w;
    }
}

static int notify_stats(const sv1_client *c, const job_tmpl *snap, int pa, uint32_t height)
{
    uint32_t bver = (uint32_t)strtoul(c->job.version, NULL, 16);
    char     bhash[65];
    mc_block_hash_hex(snap->prevhash, bhash);
    double ndiff = mc_net_diff_from_nbits(snap->nbits);

    pthread_mutex_lock(&g_stats_lock);
    int new_block = strcmp(g_block.hash, bhash) != 0;
    if (new_block) {
        snprintf(g_block.hash, sizeof g_block.hash, "%s", bhash);
        g_block.time = now_mono_s();
        g_block.net_blocks++;
    }
    g_block.net_diff = ndiff;
    if (pa >= 0 && pa < POOL_VALID_NUM) {
        g_pool_st[pa].getworks++;
        g_pool_st[pa].bver   = bver;
        g_pool_st[pa].height = height;
        if (c->job.n_merkle < 2)
            g_pool_st[pa].bad++;
        if (c->difficulty > 0)
            g_pool_st[pa].wdiff = c->difficulty;
    }
    pthread_mutex_unlock(&g_stats_lock);
    return new_block;
}

static void on_notify(core_session_ctx *ctx, const sv1_client *c, int pa)
{
    if (!job_fits(c, pa)) {
        if (c->job.clean_jobs)
            g_pending_clean = 1;
        return;
    }
    const char *ph    = c->job.prevhash ? c->job.prevhash : "";
    int         clean = c->job.clean_jobs || g_pending_clean || strcmp(ph, g_sess_prevhash) != 0;

    char merkle[MC_MERKLE_HEX_LEN];
    merkle_join(c, merkle, sizeof merkle);

    job_tmpl snap = { 0 };
    pthread_mutex_lock(&g_stratum.lock);
    uint32_t seq = g_job_seq + 1;
    if (seq == 0)
        seq++;
    snprintf(snap.version, sizeof snap.version, "%s", c->job.version);
    snprintf(snap.prevhash, sizeof snap.prevhash, "%s", ph);
    snprintf(snap.nbits, sizeof snap.nbits, "%s", c->job.nbits);
    snprintf(snap.ntime, sizeof snap.ntime, "%s", c->job.ntime);
    mc_job hj = {
        .version = snap.version, .prevhash = snap.prevhash, .ntime = snap.ntime, .nbits = snap.nbits
    };
    snap.hdr_ok = mc_header_tmpl(&hj, snap.hdr) == 0;
    if (!snap.hdr_ok) {
        pthread_mutex_unlock(&g_stratum.lock);
        osif_log(OSIF_LOG_ERR,
                "job %s unverifiable (header would not "
                "build) — its nonces cannot be checked",
                c->job.job_id);
        if (clean)
            g_pending_clean = 1;
        return;
    }
    g_version_mask = c->version_rolling ? c->version_mask : 0;
    snprintf(g_user, sizeof g_user, "%s", ctx->user ? ctx->user : "");
    g_job_seq = seq;
    if (clean)
        g_dead_seq = seq - 1;
    if (c->difficulty > 0)
        snprintf(g_diff, sizeof g_diff, "%.8g", c->difficulty);
    snap.seq          = seq;
    snap.pool         = pa;
    snap.xnonce2_size = c->xnonce2_size;
    snprintf(snap.xnonce1, sizeof snap.xnonce1, "%s", c->xnonce1);
    snprintf(snap.job_id, sizeof snap.job_id, "%s", c->job.job_id);
    snprintf(snap.diff, sizeof snap.diff, "%s", g_diff);
    snprintf(snap.mask, sizeof snap.mask, "%08x", g_version_mask);
    snprintf(snap.coinb1, sizeof snap.coinb1, "%s", c->job.coinb1 ? c->job.coinb1 : "");
    snprintf(snap.coinb2, sizeof snap.coinb2, "%s", c->job.coinb2 ? c->job.coinb2 : "");
    snprintf(snap.merkle, sizeof snap.merkle, "%s", merkle);
    g_ring[seq % JOB_RING] = snap;
    g_stratum.have_job     = 1;
    send_asic_template(&snap);
    pthread_mutex_unlock(&g_stratum.lock);
    g_pending_clean = 0;
    snprintf(g_sess_prevhash, sizeof g_sess_prevhash, "%s", ph);
    atomic_store(&g_job_at_ms, now_ms());
    session_got_job(ctx, pa);

    osif_log(OSIF_LOG_DBG,
            "Pool %d notify job %s seq=%u diff %s "
            "prevhash %.16s ntime %s nbits %s merkles %u clean=%d",
            pa, snap.job_id, seq, g_diff, snap.prevhash, snap.ntime, snap.nbits,
            (unsigned)c->job.n_merkle, clean);

    uint32_t height = mc_coinbase_height(c->job.coinb1);
    if (height)
        height--;
    if (clean) {
        pthread_mutex_lock(&g_stats_lock);
        g_local_work++;
        pthread_mutex_unlock(&g_stats_lock);
    }
    if (notify_stats(c, &snap, pa, height))
        osif_log(OSIF_LOG_INFO, "pool %d: new block, height %u", pa, height);
}

static void on_submit_untracked(const sv1_client *c, const sv1_event *ev)
{
    static fault_report_t untracked_fault; /* untracked stratum result report state */

    uint32_t bucket = c->untracked ? 32u - (uint32_t)__builtin_clz(c->untracked) : 0u;

    if (fault_report_step(&untracked_fault, bucket) != FAULT_REPORT_NONE)
        osif_log(OSIF_LOG_DBG,
                "untracked stratum result id=%d (not a share; "
                "%u untracked, %u stale, %u submits in flight)",
                ev->submit_id, c->untracked, sv1_stale_shares(), sv1_inflight_count());
}

static int on_sv1_event(void *ctx_, sv1_client *c, const sv1_event *ev)
{
    atomic_store(&g_main_beat_ms, now_ms());
    core_session_ctx *ctx = ctx_;
    int               pa  = core_pool_active();
    switch (ev->type) {
    case SV1_EV_CONFIGURED:
        osif_log(OSIF_LOG_INFO, "pool %d version-rolling %s (mask %08x)", pa,
                c->version_rolling ? "granted" : "NOT granted, mining continues without it",
                c->version_rolling ? c->version_mask : 0u);
        break;
    case SV1_EV_SUBSCRIBED:
        osif_log(OSIF_LOG_DBG,
                "Pool %d subscribed with extranonce1 "
                "%s extran2size %d",
                pa, c->xnonce1, c->xnonce2_size);
        break;
    case SV1_EV_AUTHORIZED:
        on_authorized(pa);
        break;
    case SV1_EV_PING:
        osif_log(OSIF_LOG_DBG, "Pool %d ping", pa);
        break;
    case SV1_EV_GET_VERSION:
        osif_log(OSIF_LOG_DBG, "Pool %d asked our version", pa);
        break;
    case SV1_EV_SET_VERSION_MASK:
        osif_log(OSIF_LOG_INFO,
                "pool %d changed the version-rolling mask to %08x "
                "(rolling %s)",
                pa, c->version_mask, c->version_rolling ? "on" : "off");
        break;
    case SV1_EV_SHOW_MESSAGE:
        osif_log(OSIF_LOG_INFO, "message from pool %d: %s", pa, ev->err_msg);
        break;
    case SV1_EV_RECONNECT:
        osif_log(OSIF_LOG_WARN,
                "pool %d asked us to reconnect elsewhere; "
                "ignored, staying on the configured pool",
                pa);
        break;
    case SV1_EV_ERROR:
        osif_log(OSIF_LOG_WARN,
                "pool %d sent a message that could not be "
                "understood; ignored (state %d)",
                pa, c->state);
        break;
    case SV1_EV_SET_DIFFICULTY:
        osif_log(OSIF_LOG_DBG,
                "pool %d difficulty changed to %.8g "
                "from the next job (now %s)",
                pa, c->diff_after > 0 ? c->diff_after : c->next_diff, g_diff);
        break;
    case SV1_EV_SET_EXTRANONCE:
        osif_log(OSIF_LOG_DBG,
                "Pool %d confirmed "
                "mining.extranonce.subscribe with extranonce1 %s extran2size %d",
                pa, c->xnonce1, c->xnonce2_size);
        break;
    case SV1_EV_SUBMIT_RESULT:
        on_submit_result(ctx, ev, pa);
        break;
    case SV1_EV_NOTIFY:
        on_notify(ctx, c, pa);
        break;
    case SV1_EV_SUBMIT_UNTRACKED:
        on_submit_untracked(c, ev);
        break;
    default:
        break;
    }
    if (!ctx->got_job && c->state >= SV1_AUTHORIZED &&
            now_ms() - ctx->start_ms >= STRATUM_RECV_TIMEOUT_S * 1000u) {
        osif_log(OSIF_LOG_WARN,
                "pool %d sent no usable job in %d s; "
                "trying the next pool",
                pa, STRATUM_RECV_TIMEOUT_S);
        return 1;
    }
    return 0;
}

static void pool_note_session_end(pool_set *ps, int idx, int established, int user_drop)
{
    if (user_drop)
        return;
    if (!established)
        pool_mark_dead(ps, idx);
    pthread_mutex_lock(&g_stats_lock);
    if (idx < POOL_VALID_NUM) {
        if (!established)
            g_pool_st[idx].dead = 1;
        else
            g_pool_st[idx].getfail++;
    }
    pthread_mutex_unlock(&g_stats_lock);
}

static int pool_pick(pool_set *ps, const int *prio)
{
    int best = -1;
    for (int i = 0; i < ps->count; i++)
        if (ps->pools[i].enabled && ps->pools[i].alive && (best < 0 || prio[i] < prio[best]))
            best = i;
    ps->active = best;
    return best;
}

static void sl_pool_trace(int tx, size_t wire_bytes)
{
    if (g_trace_quiet)
        return;
    int pj = core_pool_active();
    if (pj >= 0 && pj < POOL_VALID_NUM) {
        pthread_mutex_lock(&g_stats_lock);
        if (tx) {
            g_pool_st[pj].txcnt++;
            g_pool_st[pj].txbytes += (uint32_t)wire_bytes;
        } else {
            g_pool_st[pj].rxcnt++;
            g_pool_st[pj].rxbytes += (uint32_t)wire_bytes;
        }
        pthread_mutex_unlock(&g_stats_lock);
    }
}

static uint64_t sl_nominal_hashrate_hs(void)
{
    pthread_mutex_lock(&g_stats_lock);
    uint32_t mhs = g_chip.tm.mhs_mm;
    pthread_mutex_unlock(&g_stats_lock);
    if (mhs > 0u)
        return (uint64_t)mhs * 1000000ULL;
    /* Fallback 1 TH/s hint so server emits an initial SetTarget per BIP Section 2.1. */
    return 1000000000000ULL;
}

static void on_sl_set_target(const sl_client *c, int pa)
{
    pthread_mutex_lock(&g_stratum.lock);
    if (c->difficulty > 0.0)
        snprintf(g_diff, sizeof g_diff, "%.8g", c->difficulty);
    if (g_stratum.have_job && g_job_seq != 0u) {
        job_tmpl *slot = &g_ring[g_job_seq % JOB_RING];
        if (slot->seq == g_job_seq && slot->is_sl) {
            slot->sl_target_id = c->target_id;
            memcpy(slot->sl_target_be, c->target_be, 32u);
            snprintf(slot->diff, sizeof slot->diff, "%s", g_diff);
            send_asic_template(slot);
        }
    }
    pthread_mutex_unlock(&g_stratum.lock);

    pthread_mutex_lock(&g_stats_lock);
    if (pa >= 0 && pa < POOL_VALID_NUM && c->difficulty > 0.0)
        g_pool_st[pa].wdiff = c->difficulty;
    pthread_mutex_unlock(&g_stats_lock);

    osif_log(OSIF_LOG_DBG, "pool %d (stratum-local) target updated (diff %.8g)", pa, c->difficulty);
}

static void on_sl_mining_job(core_session_ctx *ctx, const sl_client *c, const sl_mining_job *job,
        int pa)
{
    uint8_t  mvouts[SL_MAX_MINER_VOUT];
    size_t   mvouts_len   = 0;
    uint16_t mvout_count  = 0;
    uint8_t  mgraffiti[SL_MAX_MINER_GRAFFITI];
    size_t   mgraffiti_len = 0;

    if (job->unallocated_sats > 0u) {
        uint8_t spk[SL_MAX_SCRIPTPUBKEY];
        size_t  spk_len = 0;
        if (!ctx->payout_address || !ctx->payout_address[0] ||
                sl_addr_to_scriptpubkey(ctx->payout_address, spk, &spk_len) != 0) {
            osif_log(OSIF_LOG_ERR,
                    "Pool %d (stratum-local) job %u has unallocatedSats=%llu but no valid "
                    "payout_address is configured; refusing to hash",
                    pa, job->job_id, (unsigned long long)job->unallocated_sats);
            return;
        }
        mvouts_len = sl_build_txout(mvouts, sizeof mvouts, job->unallocated_sats, spk, spk_len);
        if (mvouts_len == 0u) {
            osif_log(OSIF_LOG_ERR,
                    "Pool %d (stratum-local) job %u failed to build payout TxOut", pa,
                    job->job_id);
            return;
        }
        mvout_count = 1u;
    }

    if (ctx->graffiti && ctx->graffiti[0] && job->graffiti_budget > 0u &&
            job->script_sig_len == 0u) {
        size_t glen = strlen(ctx->graffiti);
        if (glen > job->graffiti_budget)
            glen = job->graffiti_budget;
        if (glen > sizeof mgraffiti)
            glen = sizeof mgraffiti;
        memcpy(mgraffiti, ctx->graffiti, glen);
        mgraffiti_len = glen;
    }

    sl_job_meta meta;
    char        coinb1[MC_COINB_HEX_LEN];
    char        coinb2[MC_COINB_HEX_LEN];
    char        merkle[MC_MERKLE_HEX_LEN];

    if (sl_build_job_parts(job, c->session_extranonce, c->session_extranonce_len,
                mgraffiti_len ? mgraffiti : NULL, mgraffiti_len, mvouts_len ? mvouts : NULL,
                mvouts_len, mvout_count, 0u, &meta, coinb1, sizeof coinb1, coinb2, sizeof coinb2,
                merkle, sizeof merkle) != 0) {
        osif_log(OSIF_LOG_ERR, "Pool %d (stratum-local) job %u rejected by budget/size check", pa,
                job->job_id);
        return;
    }

    size_t n2off   = (strlen(coinb1) + strlen(meta.xnonce1_hex)) / 2u;
    size_t cb_len  = n2off + (size_t)meta.xnonce2_size + strlen(coinb2) / 2u;
    size_t cb_tail = cb_len - (n2off - n2off % SHA256_BLOCK_BYTES) + SHA256_BLOCK_BYTES;
    if (cb_tail > MC_COINBASE_MAX) {
        osif_log(OSIF_LOG_ERR,
                "Pool %d (stratum-local) job %u not sent to ASICs: coinbase tail %zu bytes (max %d)",
                pa, job->job_id, cb_tail, MC_COINBASE_MAX);
        return;
    }

    int clean = g_pending_clean || strcmp(meta.prevhash_sv1_hex, g_sess_prevhash) != 0;

    job_tmpl snap;
    memset(&snap, 0, sizeof snap);
    pthread_mutex_lock(&g_stratum.lock);
    uint32_t seq = g_job_seq + 1u;
    if (seq == 0u)
        seq++;
    snprintf(snap.version, sizeof snap.version, "%s", meta.version_hex);
    snprintf(snap.prevhash, sizeof snap.prevhash, "%s", meta.prevhash_sv1_hex);
    snprintf(snap.nbits, sizeof snap.nbits, "%s", meta.nbits_hex);
    snprintf(snap.ntime, sizeof snap.ntime, "%s", meta.ntime_hex);
    mc_job hj = {
        .version = snap.version, .prevhash = snap.prevhash, .ntime = snap.ntime, .nbits = snap.nbits
    };
    snap.hdr_ok = mc_header_tmpl(&hj, snap.hdr) == 0;
    if (!snap.hdr_ok) {
        pthread_mutex_unlock(&g_stratum.lock);
        osif_log(OSIF_LOG_ERR, "Pool %d (stratum-local) job %u header failed to build", pa,
                job->job_id);
        if (clean)
            g_pending_clean = 1;
        return;
    }
    g_version_mask = meta.version_mask;
    snprintf(g_user, sizeof g_user, "%s", ctx->user ? ctx->user : "");
    g_job_seq = seq;
    if (clean)
        g_dead_seq = seq - 1u;
    if (c->difficulty > 0.0)
        snprintf(g_diff, sizeof g_diff, "%.8g", c->difficulty);

    snap.seq            = seq;
    snap.pool           = pa;
    snap.xnonce2_size   = meta.xnonce2_size;
    snap.is_sl          = 1;
    snap.sl_job_id      = job->job_id;
    snap.sl_weight_need = meta.coinbase_weight_need;
    snap.sl_target_id   = c->target_id;
    memcpy(snap.sl_target_be, c->target_be, 32u);
    snap.sl_xnonce1_len = c->session_extranonce_len;
    memcpy(snap.sl_xnonce1, c->session_extranonce, c->session_extranonce_len);
    snap.sl_graffiti_len = (uint8_t)mgraffiti_len;
    if (mgraffiti_len > 0u)
        memcpy(snap.sl_graffiti, mgraffiti, mgraffiti_len);
    snap.sl_vouts_len  = (uint8_t)mvouts_len;
    snap.sl_vout_count = mvout_count;
    if (mvouts_len > 0u)
        memcpy(snap.sl_vouts, mvouts, mvouts_len);
    snprintf(snap.xnonce1, sizeof snap.xnonce1, "%s", meta.xnonce1_hex);
    snprintf(snap.job_id, sizeof snap.job_id, "%u", job->job_id);
    snprintf(snap.diff, sizeof snap.diff, "%s", g_diff);
    snprintf(snap.mask, sizeof snap.mask, "%s", meta.mask_hex);
    snprintf(snap.coinb1, sizeof snap.coinb1, "%s", coinb1);
    snprintf(snap.coinb2, sizeof snap.coinb2, "%s", coinb2);
    snprintf(snap.merkle, sizeof snap.merkle, "%s", merkle);
    g_ring[seq % JOB_RING] = snap;
    g_stratum.have_job     = 1;
    send_asic_template(&snap);
    pthread_mutex_unlock(&g_stratum.lock);

    g_pending_clean = 0;
    snprintf(g_sess_prevhash, sizeof g_sess_prevhash, "%s", meta.prevhash_sv1_hex);
    atomic_store(&g_job_at_ms, now_ms());
    session_got_job(ctx, pa);

    if (clean) {
        pthread_mutex_lock(&g_stats_lock);
        g_local_work++;
        pthread_mutex_unlock(&g_stats_lock);
    }

    char bhash[65];
    mc_block_hash_hex(snap.prevhash, bhash);
    double ndiff = mc_net_diff_from_nbits(snap.nbits);

    pthread_mutex_lock(&g_stats_lock);
    int new_block = strcmp(g_block.hash, bhash) != 0;
    if (new_block) {
        snprintf(g_block.hash, sizeof g_block.hash, "%s", bhash);
        g_block.time = now_mono_s();
        g_block.net_blocks++;
    }
    g_block.net_diff = ndiff;
    if (pa >= 0 && pa < POOL_VALID_NUM) {
        g_pool_st[pa].getworks++;
        g_pool_st[pa].bver   = job->version;
        g_pool_st[pa].height = job->height;
        if (job->merkle_path.len / 32u < 2u)
            g_pool_st[pa].bad++;
        if (c->difficulty > 0.0)
            g_pool_st[pa].wdiff = c->difficulty;
    }
    pthread_mutex_unlock(&g_stats_lock);

    if (new_block)
        osif_log(OSIF_LOG_INFO, "pool %d (stratum-local): new block, height %u", pa, job->height);
}

static void on_sl_share_response(core_session_ctx *ctx, const sl_event *ev, int pa)
{
    int accepted = (ev->share_status == SL_SHARE_ACCEPTED);
    pthread_mutex_lock(&g_stratum.lock);
    mc_pipeline_on_result(ctx->pipe, accepted);
    mc_tally tally = ctx->pipe->tally;
    pthread_mutex_unlock(&g_stratum.lock);

    time_t now = time(NULL);
    double d   = ev->share_matched && ev->share_diff > 0.0 ? ev->share_diff : atof(g_diff);
    if (d <= 0.0)
        d = 1.0;

    pthread_mutex_lock(&g_stats_lock);
    if (pa >= 0 && pa < POOL_VALID_NUM) {
        if (accepted) {
            g_pool_st[pa].acc++;
            g_pool_st[pa].dacc += d;
            g_pool_st[pa].lsdiff = d;
            g_pool_st[pa].ltime  = (uint32_t)now;
        } else if (ev->share_status == SL_SHARE_STALE) {
            g_pool_st[pa].stale++;
            g_pool_st[pa].dstale += d;
        } else {
            g_pool_st[pa].rej++;
            g_pool_st[pa].drej += d;
        }
    }
    uint32_t lag = 0;
    if (g_ping.inflight && g_ping.sent_ms)
        lag = ping_sample();
    if (accepted)
        g_diff_acc += d;
    else
        g_diff_rej += d;
    pthread_mutex_unlock(&g_stats_lock);

    if (lag > 0u)
        osif_log(OSIF_LOG_INFO, "pool %d (stratum-local) took %u s to answer a share", pa, lag);

    if (ev->block_found)
        osif_log(OSIF_LOG_INFO, "BLOCK FOUND on pool %d (stratum-local) job=%u share_id=%u", pa,
                ev->job_id, ev->share_id);
    else if (accepted)
        osif_log(OSIF_LOG_DBG,
                "Accepted (stratum-local) pool %d job=%u share_id=%u, %u accepted / %u rejected",
                pa, ev->job_id, ev->share_id, tally.accepted, tally.rejected);
    else
        osif_log(OSIF_LOG_WARN,
                "Rejected (stratum-local) pool %d job=%u share_id=%u status=%u (%s), "
                "%u accepted / %u rejected",
                pa, ev->job_id, ev->share_id, ev->share_status,
                ev->reason[0] ? ev->reason : "no reason given", tally.accepted, tally.rejected);
}

static int on_sl_event(void *ctx_, sl_client *c, const sl_event *ev)
{
    atomic_store(&g_main_beat_ms, now_ms());
    core_session_ctx *ctx = ctx_;
    int               pa  = core_pool_active();

    switch (ev->type) {
    case SL_EV_REGISTERED:
        osif_log(OSIF_LOG_INFO,
                "registered with stratum-local pool %d (%s / %s, magic 0x%08x, xnonce %uB)", pa,
                c->server_identity[0] ? c->server_identity : "unknown",
                c->server_agent[0] ? c->server_agent : "unknown", c->network_magic,
                c->session_extranonce_len);
        break;
    case SL_EV_REGISTER_REFUSED:
        osif_log(OSIF_LOG_WARN, "stratum-local pool %d refused registration (status=%u: %s)", pa,
                ev->reg_status, ev->reason[0] ? ev->reason : "no reason");
        break;
    case SL_EV_SET_TARGET:
        on_sl_set_target(c, pa);
        break;
    case SL_EV_MINING_JOB:
        on_sl_mining_job(ctx, c, ev->job, pa);
        break;
    case SL_EV_SHARE_RESPONSE:
        on_sl_share_response(ctx, ev, pa);
        break;
    case SL_EV_ERROR:
        osif_log(OSIF_LOG_WARN, "stratum-local pool %d sent malformed or invalid message", pa);
        break;
    default:
        break;
    }

    if (!ctx->got_job && c->state >= SL_REGISTERED &&
            now_ms() - ctx->start_ms >= STRATUM_RECV_TIMEOUT_S * 1000u) {
        osif_log(OSIF_LOG_WARN, "pool %d (stratum-local) sent no usable job in %d s", pa,
                STRATUM_RECV_TIMEOUT_S);
        return 1;
    }
    return 0;
}

static void pool_session_sl(pool_set *ps, int idx, const pool_t *p, const char *purl,
        mc_pipeline *pipe)
{
    char host[POOL_URL_MAX];
    char payout[129];
    char graffiti[SL_MAX_MINER_GRAFFITI + 1];
    int  port = SL_DEFAULT_PORT;
    if (sl_parse_url_ex(purl, host, sizeof host, &port, payout, sizeof payout, graffiti,
                sizeof graffiti) != 0) {
        osif_log(OSIF_LOG_ERR, "pool %d has an invalid stratum-local URL (%s); skipping it", idx,
                p->url);
        pool_note_session_end(ps, idx, 0, 0);
        return;
    }

    sl_transport t;
    int          is_tls = sl_is_tls_url(purl);
    int          rc = is_tls ? sl_tls_connect(&t, host, port, NULL) : sl_tcp_connect(&t, host, port);
    if (rc != STRATUM_CONNECT_OK) {
        /* clang-format off */
        const char *why = rc == STRATUM_CONNECT_RESOLVE ? "name resolution" :
                rc == STRATUM_CONNECT_TIMEOUT ? "connect timed out" :
                strerror(errno);
        /* clang-format on */
        osif_log(OSIF_LOG_WARN, "cannot connect to stratum-local pool %d (%s:%d): %s; retrying",
                idx, host, port, why);
        pool_note_session_end(ps, idx, 0, 0);
        return;
    }
    osif_log(OSIF_LOG_INFO, "connected to stratum-local pool %d (%s:%d)", idx, host, port);
    publish_active_pool(idx);
    sl_set_trace(sl_pool_trace);

    pthread_mutex_lock(&g_stats_lock);
    if (g_netfail_time[g_netfail_index] != 0) {
        g_netfail_time[g_netfail_index + 1] = (uint32_t)time(NULL);
        g_netfail_index                     = (g_netfail_index + 2) % 8;
    }
    pthread_mutex_unlock(&g_stats_lock);

    sl_client sl;
    sl_client_init(&sl);

    pthread_mutex_lock(&g_stratum.lock);
    g_stratum.sl_t      = &t;
    g_stratum.sl_c      = &sl;
    g_stratum.have_job  = 0;
    g_stratum.user_drop = 0;
    pthread_mutex_unlock(&g_stratum.lock);

    int              outranked = pool_outranked(idx);
    core_session_ctx ctx       = {
        .pipe           = pipe,
        .user           = p->user,
        .payout_address = payout,
        .graffiti       = graffiti,
        .start_ms       = now_ms(),
    };
    int              end       = STRATUM_END_STOPPED;
    if (!outranked) {
        end = sl_session_run(&sl, &t, p->user, POOL_USER_AGENT, sl_nominal_hashrate_hs(),
                on_sl_event, &ctx);
    } else {
        pthread_mutex_lock(&g_stratum.lock);
        g_stratum.user_drop = 1;
        pthread_mutex_unlock(&g_stratum.lock);
    }

    int established = sl_session_established(&sl) && ctx.got_job;
    if (established)
        pool_backoff_reset(ps);
    session_drop();

    double   dstale  = 0.0;
    uint32_t cleared = sl_inflight_clear(&sl, &dstale);
    pthread_mutex_lock(&g_stratum.lock);
    int user_drop = g_stratum.user_drop;
    pthread_mutex_unlock(&g_stratum.lock);
    if (cleared) {
        pthread_mutex_lock(&g_stats_lock);
        if (idx < POOL_VALID_NUM) {
            g_pool_st[idx].stale += cleared;
            g_pool_st[idx].dstale += dstale;
        }
        pthread_mutex_unlock(&g_stats_lock);
        osif_log(OSIF_LOG_WARN, "Lost %u shares due to stratum-local disconnect on pool %d",
                cleared, idx);
    }

    sl_tcp_close(&t);
    publish_active_pool(-1);

    pthread_mutex_lock(&g_stats_lock);
    g_netfail_time[g_netfail_index]     = (uint32_t)time(NULL);
    g_netfail_time[g_netfail_index + 1] = 0;
    g_pool_failcnt++;
    pthread_mutex_unlock(&g_stats_lock);

    osif_log(OSIF_LOG_WARN, "Stratum Local connection to pool %d interrupted: %s; reconnecting",
            idx, stratum_end_str(end));
    pool_note_session_end(ps, idx, established, user_drop);
    if (!user_drop)
        osif_sleep_ms((uint32_t)pool_backoff_next(ps));
}

void pool_session_once(pool_set *ps, mc_pipeline *pipe)
{
    atomic_store(&g_main_beat_ms, now_ms());
    int prio[POOL_VALID_NUM];
    sync_pool_policy(ps, prio);

    int idx = pool_pick(ps, prio);
    if (idx < 0) {
        for (int i = 0; i < ps->count; i++)
            pool_mark_alive(ps, i);
        osif_sleep_ms((uint32_t)pool_backoff_next(ps));
        return;
    }
    const pool_t *p = &ps->pools[idx];

    char purl[POOL_URL_MAX];
    snprintf(purl, sizeof purl, "%s", p->url);
    int   xnsub = 0;
    char *h     = strchr(purl, '#');
    if (h) {
        xnsub = !strcmp(h, "#xnsub");
        *h    = '\0';
    }

    if (sl_is_url(purl)) {
        pool_session_sl(ps, idx, p, purl, pipe);
        return;
    }

    char host[POOL_URL_MAX];
    int  port = 0;
    if (stratum_parse_url(purl, host, sizeof host, &port) != 0) {
        osif_log(OSIF_LOG_ERR, "pool %d has an invalid URL (%s); skipping it", idx, p->url);
        pool_note_session_end(ps, idx, 0, 0);
        return;
    }

    stratum_transport t;
    int               rc = stratum_tcp_connect(&t, host, port);
    if (rc != STRATUM_CONNECT_OK) {
        /* clang-format off */
        const char *why = rc == STRATUM_CONNECT_RESOLVE ? "name resolution" :
                rc == STRATUM_CONNECT_TIMEOUT ? "connect timed out" :
                strerror(errno);
        /* clang-format on */
        osif_log(OSIF_LOG_WARN, "cannot connect to pool %d (%s:%d): %s; retrying", idx, host, port,
                why);
        pool_note_session_end(ps, idx, 0, 0);
        return;
    }
    osif_log(OSIF_LOG_INFO, "connected to pool %d (%s:%d)", idx, host, port);
    publish_active_pool(idx);

    pthread_mutex_lock(&g_stats_lock);
    if (g_netfail_time[g_netfail_index] != 0) {
        g_netfail_time[g_netfail_index + 1] = (uint32_t)time(NULL);
        g_netfail_index                     = (g_netfail_index + 2) % 8;
    }
    pthread_mutex_unlock(&g_stats_lock);

    pthread_mutex_lock(&g_stratum.lock);
    g_stratum.t         = &t;
    g_stratum.have_job  = 0;
    g_stratum.user_drop = 0;
    pthread_mutex_unlock(&g_stratum.lock);

    int outranked = pool_outranked(idx);

    sv1_client sv1;
    sv1_init(&sv1);
    sv1.extranonce_subscribe = xnsub;
    core_session_ctx ctx     = { .pipe = pipe, .user = p->user, .start_ms = now_ms() };
    int              end     = STRATUM_END_STOPPED;
    if (!outranked) {
        end = stratum_run(&sv1, &t, p->user, p->pass, POOL_USER_AGENT, on_sv1_event, &ctx);
    } else {
        pthread_mutex_lock(&g_stratum.lock);
        g_stratum.user_drop = 1;
        pthread_mutex_unlock(&g_stratum.lock);
    }
    int established = stratum_session_established(&sv1) && ctx.got_job;
    if (established)
        pool_backoff_reset(ps);
    session_drop();
    double dstale = 0;
    pthread_mutex_lock(&g_stratum.lock);
    int      user_drop = g_stratum.user_drop;
    uint32_t cleared   = sv1_clear_inflight(&pipe->sv1, &dstale);
    uint32_t stale     = pipe->sv1.stale;
    pthread_mutex_unlock(&g_stratum.lock);
    if (cleared) {
        pthread_mutex_lock(&g_stats_lock);
        if (idx < POOL_VALID_NUM) {
            g_pool_st[idx].stale += cleared;
            g_pool_st[idx].dstale += dstale;
        }
        pthread_mutex_unlock(&g_stats_lock);
        osif_log(OSIF_LOG_WARN,
                "Lost %u shares due to stratum "
                "disconnect on pool %d (stale total %u)",
                cleared, idx, stale);
    }
    sv1_free(&sv1);

    stratum_tcp_close(&t);
    publish_active_pool(-1);

    pthread_mutex_lock(&g_stats_lock);
    g_netfail_time[g_netfail_index]     = (uint32_t)time(NULL);
    g_netfail_time[g_netfail_index + 1] = 0;
    g_pool_failcnt++;
    pthread_mutex_unlock(&g_stats_lock);

    osif_log(OSIF_LOG_WARN,
            "Stratum connection to pool %d "
            "interrupted: %s — reconnecting",
            idx, stratum_end_str(end));
    pool_note_session_end(ps, idx, established, user_drop);
    if (!user_drop)
        osif_sleep_ms((uint32_t)pool_backoff_next(ps));
}
