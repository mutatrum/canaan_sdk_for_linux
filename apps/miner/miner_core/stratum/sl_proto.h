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
 * Stratum Local binary protocol codec, validation, and coinbase helpers.
 * Zero-allocation single-segment unpacked Cap'n Proto wire format matching
 * proto/stratum.capnp (@0xbf812c39e2a4a701); no network I/O.
 */
#ifndef SL_PROTO_H
#define SL_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define SL_DEFAULT_PORT           3332
#define SL_DEFAULT_TLS_PORT       4332
#define SL_MAX_FRAME_SIZE         (1024u * 1024u) /* 1 MiB protocol frame bound */
#define SL_MAX_EXTRANONCE         16
#define SL_MAX_SESSION_EXTRANONCE 8
#define SL_MAX_SCRIPTSIG          100
#define SL_MAX_MERKLE             32
#define SL_MAX_INFLIGHT           256
#define SL_TEXT_MAX               128
#define SL_MAX_SCRIPTPUBKEY       64
#define SL_MAX_MINER_VOUT         96 /* 8B value + 1B len + up to 64B scriptPubKey */
#define SL_MAX_MINER_GRAFFITI     64

/* Bitcoin P2P network magic values (little-endian UInt32). */
#define SL_MAGIC_MAINNET  0xD9B4BEF9u
#define SL_MAGIC_TESTNET4 0x283F161Cu
#define SL_MAGIC_TESTNET5 0x45564946u /* BIP 95 */
#define SL_MAGIC_SIGNET   0x40CF030Au
#define SL_MAGIC_REGTEST  0xDAB5BFFAu

/* StratumMessage union discriminants. */
typedef enum {
    SL_TAG_REGISTER_REQ  = 0,
    SL_TAG_REGISTER_RESP = 1,
    SL_TAG_MINING_JOB    = 2,
    SL_TAG_SUBMIT_SHARE  = 3,
    SL_TAG_SHARE_RESP    = 4,
    SL_TAG_SET_TARGET    = 5,
} sl_msg_tag;

typedef enum {
    SL_REG_ACCEPTED     = 0,
    SL_REG_UNAUTHORIZED = 1,
    SL_REG_REJECTED     = 2,
} sl_reg_status;

typedef enum {
    SL_SHARE_ACCEPTED = 0,
    SL_SHARE_STALE    = 1,
    SL_SHARE_REJECTED = 2,
} sl_share_status;

/* Decode return codes. */
enum {
    SL_DECODE_OK          = 0,
    SL_DECODE_UNKNOWN_TAG = 1, /* forward-compatible unknown union tag; client ignores */
    SL_DECODE_ERR         = -1,
};

typedef struct {
    const uint8_t *ptr;
    size_t         len;
} sl_slice;

typedef struct {
    uint16_t status;
    uint32_t network_magic;
    sl_slice server_identity;
    sl_slice server_agent;
    sl_slice session_extranonce;
    sl_slice reject_reason;
} sl_register_resp;

typedef struct {
    uint32_t job_id;
    uint32_t version_rolling_mask;
    uint32_t coinbase_version;
    uint32_t coinbase_sequence;
    uint32_t coinbase_locktime;
    uint16_t template_vout_count;
    uint16_t tx_count;
    uint32_t version;
    uint32_t ntime;
    uint32_t nbits;
    uint32_t height;
    uint64_t total_sats;
    uint64_t unallocated_sats;
    uint32_t coinbase_weight_budget;
    uint8_t  graffiti_budget;
    uint8_t  script_sig_len;
    sl_slice script_sig_head;
    sl_slice template_graffiti;
    sl_slice script_sig_tail;
    sl_slice template_vouts;
    sl_slice merkle_path;
    sl_slice prev_hash;
} sl_mining_job;

typedef struct {
    uint8_t        share_id;
    uint8_t        target_id;
    uint32_t       job_id;
    uint32_t       nonce;
    uint32_t       ntime;
    uint32_t       version;
    const uint8_t *miner_extranonce;
    size_t         miner_extranonce_len;
    const uint8_t *miner_graffiti;
    size_t         miner_graffiti_len;
    uint16_t       miner_vout_count;
    const uint8_t *miner_vouts;
    size_t         miner_vouts_len;
    uint32_t       coinbase_weight_need;
} sl_submit_share;

typedef struct {
    uint8_t  share_id;
    uint8_t  block_found;
    uint16_t status;
    uint32_t job_id;
    sl_slice reason;
} sl_share_resp;

typedef struct {
    uint8_t target_id;
    uint8_t target_le[32];
} sl_set_target;

/* Decoded inbound server message; slices borrow the caller's frame buffer. */
typedef struct {
    uint16_t tag;
    union {
        sl_register_resp reg_resp;
        sl_mining_job    job;
        sl_share_resp    share_resp;
        sl_set_target    set_target;
    } u;
} sl_msg;

/* In-flight share correlation entry. */
typedef struct {
    uint8_t  active;
    uint32_t job_id;
    double   diff;
} sl_inflight_slot;

typedef enum {
    SL_INIT = 0,
    SL_REGISTERED,
    SL_MINING,
} sl_state;

typedef struct {
    sl_state         state;
    uint32_t         network_magic;
    uint8_t          session_extranonce[SL_MAX_SESSION_EXTRANONCE];
    uint8_t          session_extranonce_len;
    char             server_identity[SL_TEXT_MAX];
    char             server_agent[SL_TEXT_MAX];
    uint8_t          target_id;
    uint8_t          target_le[32];
    uint8_t          target_be[32];
    int              has_target;
    double           difficulty;
    uint8_t          next_share_id;
    sl_inflight_slot inflight[SL_MAX_INFLIGHT];
    uint32_t         inflight_count;
    uint32_t         accepted;
    uint32_t         rejected;
    uint32_t         stale;
} sl_client;

/* Outputs from converting a Stratum Local MiningJob into ASIC template fields. */
typedef struct {
    int      xnonce2_size;
    uint32_t coinbase_weight_need;
    uint32_t version_mask;
    char     version_hex[16];
    char     prevhash_sv1_hex[72];
    char     nbits_hex[16];
    char     ntime_hex[16];
    char     xnonce1_hex[68];
    char     mask_hex[16];
} sl_job_meta;

/* URL detection and parsing (supports stratum-local://, stratum-local+tls://,
 * and optional ?payout=<addr>&graffiti=<tag>). */
int sl_is_url(const char *url);
int sl_is_tls_url(const char *url);
int sl_parse_url(const char *url, char *host, size_t host_cap, int *port);
int sl_parse_url_ex(const char *url, char *host, size_t host_cap, int *port, char *payout,
        size_t payout_cap, char *graffiti, size_t graffiti_cap);

/* Client state helpers. */
void     sl_client_init(sl_client *c);
int      sl_inflight_alloc(sl_client *c, uint32_t job_id, double diff, uint8_t *out_share_id);
int      sl_inflight_match(sl_client *c, uint32_t job_id, uint8_t share_id, double *out_diff);
uint32_t sl_inflight_clear(sl_client *c, double *out_diff);

/* Wire encoders (write self-framed single-segment Cap'n Proto stream; return total bytes or -1). */
int sl_encode_register_req(uint8_t *out, size_t cap, const char *user_identity,
        const char *user_agent, uint64_t nominal_hash_rate);
int sl_encode_submit_share(uint8_t *out, size_t cap, const sl_submit_share *s);

/* Wire decoder (takes complete self-framed Cap'n Proto stream starting at Word 0). */
int sl_decode_frame(const uint8_t *payload, size_t payload_len, sl_msg *out);

/* Validation, coinbase assembly, and target utilities. */
size_t sl_compact_size_len(uint32_t n);
size_t sl_compact_size_write(uint8_t *out, uint32_t n);
size_t sl_compact_size_delta(uint32_t base, uint32_t added);
int    sl_validate_job(const sl_mining_job *job);
int    sl_build_job_parts(const sl_mining_job *job, const uint8_t *session_xnonce,
           size_t session_xnonce_len, const uint8_t *miner_graffiti, size_t miner_graffiti_len,
           const uint8_t *miner_vouts, size_t miner_vouts_len, uint16_t miner_vout_count,
           uint32_t max_version_mask, sl_job_meta *meta, char *coinb1_hex, size_t coinb1_cap,
           char *coinb2_hex, size_t coinb2_cap, char *merkle_hex, size_t merkle_cap);

void   sl_target_le_to_be(const uint8_t target_le[32], uint8_t target_be[32]);
double sl_target_to_diff(const uint8_t target_le[32]);
int    sl_hash_meets_target_be(const uint8_t h_be[32], const uint8_t target_be[32]);

/* Bitcoin payout address -> scriptPubKey and serialized TxOut helpers. */
int    sl_addr_to_scriptpubkey(const char *addr, uint8_t *script, size_t *script_len);
size_t sl_build_txout(uint8_t *out, size_t cap, uint64_t sats, const uint8_t *script,
           size_t script_len);

#endif /* SL_PROTO_H */
