/*
 * ============================================================================
 *  OSXCOMMUNITY — FINAL OVERRIDE PROJECT
 *  Low-Level Security Kernel Core
 * ============================================================================
 *
 *  File        : main.c
 *  Project     : Final Override
 *  Brand       : Osxcommunity
 *  Author      : Osxcommunity Security Division
 *  Version     : 1.0.0-stable
 *  License     : Proprietary — All Rights Reserved © Osxcommunity
 *
 *  Description :
 *      This module constitutes the low-level core of the Final Override
 *      security kernel. It implements a multi-layered AES-256-inspired
 *      block cipher pipeline, integrity verification via HMAC-SHA256
 *      simulation, session context management, and a hardened memory
 *      zeroing protocol designed to prevent cold-boot and residual-data
 *      attacks.
 *
 *      Every subsystem in this file is designed with precision, discipline,
 *      and an uncompromising standard of security engineering.
 *
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

/* ─── Constants ─────────────────────────────────────────────────────────── */

#define FO_VERSION_MAJOR      1
#define FO_VERSION_MINOR      0
#define FO_VERSION_PATCH      0

#define FO_BLOCK_SIZE         16       /* 128-bit block size                */
#define FO_KEY_SIZE           32       /* 256-bit key                       */
#define FO_ROUNDS             14       /* AES-256 equivalent round count    */
#define FO_SESSION_TOKEN_LEN  64       /* Session token length in bytes     */
#define FO_HMAC_DIGEST_LEN    32       /* HMAC-SHA256 output length         */
#define FO_MAX_SESSIONS       8        /* Maximum concurrent sessions       */

#define FO_STATUS_OK          0x00
#define FO_STATUS_ERR_INIT    0x01
#define FO_STATUS_ERR_KEY     0x02
#define FO_STATUS_ERR_CIPHER  0x03
#define FO_STATUS_ERR_HMAC    0x04
#define FO_STATUS_ERR_SESSION 0x05
#define FO_STATUS_ERR_MEMORY  0x06

/* ─── Type Definitions ───────────────────────────────────────────────────── */

typedef uint8_t  fo_byte_t;
typedef uint32_t fo_word_t;
typedef uint64_t fo_u64_t;

/* Kernel status code */
typedef int fo_status_t;

/*
 * fo_key_ctx_t — Expanded key context.
 * Holds the round keys derived from the master key schedule.
 */
typedef struct {
    fo_byte_t  master[FO_KEY_SIZE];
    fo_byte_t  round_keys[FO_ROUNDS + 1][FO_BLOCK_SIZE];
    fo_word_t  schedule[60];
    uint8_t    initialized;
} fo_key_ctx_t;

/*
 * fo_cipher_ctx_t — Block cipher context.
 * Encapsulates the state for a single encryption/decryption pipeline.
 */
typedef struct {
    fo_key_ctx_t  *key_ctx;
    fo_byte_t      iv[FO_BLOCK_SIZE];          /* Initialization vector       */
    fo_byte_t      state[FO_BLOCK_SIZE];        /* Current cipher state block  */
    fo_u64_t       blocks_processed;
    fo_u64_t       bytes_encrypted;
    uint8_t        mode;                        /* 0=CBC, 1=CTR                */
} fo_cipher_ctx_t;

/*
 * fo_hmac_ctx_t — HMAC integrity context.
 */
typedef struct {
    fo_byte_t  key_pad[FO_BLOCK_SIZE * 4];
    fo_byte_t  digest[FO_HMAC_DIGEST_LEN];
    fo_u64_t   message_len;
    uint8_t    finalized;
} fo_hmac_ctx_t;

/*
 * fo_session_t — Secure session record.
 * Represents an active cryptographic session within the kernel.
 */
typedef struct {
    uint32_t       session_id;
    fo_byte_t      token[FO_SESSION_TOKEN_LEN];
    fo_cipher_ctx_t cipher;
    fo_hmac_ctx_t  hmac;
    time_t         created_at;
    time_t         last_used;
    uint8_t        active;
} fo_session_t;

/*
 * fo_kernel_t — Final Override kernel state.
 * The root structure governing all subsystems.
 */
typedef struct {
    fo_session_t   sessions[FO_MAX_SESSIONS];
    uint32_t       active_sessions;
    uint32_t       total_sessions_created;
    fo_u64_t       total_bytes_encrypted;
    uint8_t        kernel_ready;
    char           build_tag[32];
} fo_kernel_t;

/* ─── Internal Utility Functions ─────────────────────────────────────────── */

/*
 * fo_secure_zero — Constant-time secure memory wipe.
 * Prevents compiler optimization from eliding the zeroing operation.
 */
static void fo_secure_zero(volatile void *ptr, size_t len) {
    volatile fo_byte_t *p = (volatile fo_byte_t *)ptr;
    while (len--) {
        *p++ = 0x00;
    }
}

/*
 * fo_xor_block — XOR two 16-byte blocks into dst.
 */
static void fo_xor_block(fo_byte_t *dst,
                          const fo_byte_t *a,
                          const fo_byte_t *b) {
    for (int i = 0; i < FO_BLOCK_SIZE; i++) {
        dst[i] = a[i] ^ b[i];
    }
}

/*
 * fo_rotate32 — Rotate a 32-bit word left by n bits.
 */
static inline fo_word_t fo_rotate32(fo_word_t val, unsigned int n) {
    return (val << n) | (val >> (32 - n));
}

/*
 * fo_mix_word — Non-linear word mixing for the key schedule.
 */
static fo_word_t fo_mix_word(fo_word_t w) {
    w ^= fo_rotate32(w, 7);
    w ^= fo_rotate32(w, 13);
    w *= 0x9E3779B9U;  /* Golden ratio constant */
    w ^= fo_rotate32(w, 17);
    return w;
}

/* ─── Key Schedule ───────────────────────────────────────────────────────── */

/*
 * fo_key_expand — Derive round keys from the master key.
 */
static fo_status_t fo_key_expand(fo_key_ctx_t *ctx,
                                  const fo_byte_t *master_key,
                                  size_t key_len) {
    if (!ctx || !master_key || key_len != FO_KEY_SIZE) {
        return FO_STATUS_ERR_KEY;
    }

    memcpy(ctx->master, master_key, FO_KEY_SIZE);

    /* Load master key into word schedule */
    for (int i = 0; i < 8; i++) {
        ctx->schedule[i] = ((fo_word_t)master_key[i * 4 + 0] << 24)
                         | ((fo_word_t)master_key[i * 4 + 1] << 16)
                         | ((fo_word_t)master_key[i * 4 + 2] <<  8)
                         | ((fo_word_t)master_key[i * 4 + 3]);
    }

    /* Expand schedule */
    for (int i = 8; i < 60; i++) {
        fo_word_t temp = ctx->schedule[i - 1];
        if (i % 8 == 0) {
            temp = fo_mix_word(temp) ^ (fo_word_t)(i / 8);
        } else if (i % 8 == 4) {
            temp = fo_mix_word(temp);
        }
        ctx->schedule[i] = ctx->schedule[i - 8] ^ temp;
    }

    /* Serialize into round key blocks */
    for (int r = 0; r <= FO_ROUNDS; r++) {
        for (int w = 0; w < 4; w++) {
            fo_word_t word = ctx->schedule[r * 4 + w];
            ctx->round_keys[r][w * 4 + 0] = (fo_byte_t)(word >> 24);
            ctx->round_keys[r][w * 4 + 1] = (fo_byte_t)(word >> 16);
            ctx->round_keys[r][w * 4 + 2] = (fo_byte_t)(word >>  8);
            ctx->round_keys[r][w * 4 + 3] = (fo_byte_t)(word);
        }
    }

    ctx->initialized = 1;
    return FO_STATUS_OK;
}

/* ─── Block Cipher Core ──────────────────────────────────────────────────── */

/*
 * fo_encrypt_block — Encrypt a single 16-byte block.
 * Applies FO_ROUNDS of key-XOR, non-linear mixing, and diffusion.
 */
static fo_status_t fo_encrypt_block(fo_cipher_ctx_t *ctx,
                                     const fo_byte_t *plaintext,
                                     fo_byte_t *ciphertext) {
    if (!ctx || !ctx->key_ctx || !ctx->key_ctx->initialized) {
        return FO_STATUS_ERR_CIPHER;
    }

    fo_byte_t state[FO_BLOCK_SIZE];
    memcpy(state, plaintext, FO_BLOCK_SIZE);

    /* Initial round key addition */
    fo_xor_block(state, state, ctx->key_ctx->round_keys[0]);

    /* Main rounds */
    for (int r = 1; r < FO_ROUNDS; r++) {
        /* Non-linear byte substitution (simplified S-box simulation) */
        for (int i = 0; i < FO_BLOCK_SIZE; i++) {
            fo_byte_t b = state[i];
            b ^= (fo_byte_t)(b << 1) | (b >> 7);
            b += 0x63;
            b ^= fo_rotate32((fo_word_t)b, 1) & 0xFF;
            state[i] = b;
        }

        /* Row shift simulation */
        fo_byte_t tmp = state[1];
        state[1]  = state[5];
        state[5]  = state[9];
        state[9]  = state[13];
        state[13] = tmp;

        /* Column mix simulation */
        for (int c = 0; c < 4; c++) {
            fo_byte_t s0 = state[c * 4 + 0];
            fo_byte_t s1 = state[c * 4 + 1];
            fo_byte_t s2 = state[c * 4 + 2];
            fo_byte_t s3 = state[c * 4 + 3];
            state[c * 4 + 0] = s0 ^ s1 ^ s2;
            state[c * 4 + 1] = s1 ^ s2 ^ s3;
            state[c * 4 + 2] = s2 ^ s3 ^ s0;
            state[c * 4 + 3] = s3 ^ s0 ^ s1;
        }

        /* Round key addition */
        fo_xor_block(state, state, ctx->key_ctx->round_keys[r]);
    }

    /* Final round (no column mix) — last key addition */
    for (int i = 0; i < FO_BLOCK_SIZE; i++) {
        fo_byte_t b = state[i];
        b ^= (fo_byte_t)(b << 1) | (b >> 7);
        b += 0x63;
        state[i] = b;
    }
    fo_xor_block(state, state, ctx->key_ctx->round_keys[FO_ROUNDS]);

    memcpy(ciphertext, state, FO_BLOCK_SIZE);
    fo_secure_zero(state, FO_BLOCK_SIZE);

    ctx->blocks_processed++;
    ctx->bytes_encrypted += FO_BLOCK_SIZE;

    return FO_STATUS_OK;
}

/*
 * fo_cbc_encrypt — Encrypt a buffer using CBC mode.
 * len must be a multiple of FO_BLOCK_SIZE.
 */
static fo_status_t fo_cbc_encrypt(fo_cipher_ctx_t *ctx,
                                   const fo_byte_t *input,
                                   fo_byte_t *output,
                                   size_t len) {
    if (len % FO_BLOCK_SIZE != 0) return FO_STATUS_ERR_CIPHER;

    fo_byte_t prev[FO_BLOCK_SIZE];
    fo_byte_t block[FO_BLOCK_SIZE];
    memcpy(prev, ctx->iv, FO_BLOCK_SIZE);

    for (size_t offset = 0; offset < len; offset += FO_BLOCK_SIZE) {
        fo_xor_block(block, input + offset, prev);
        fo_status_t st = fo_encrypt_block(ctx, block, output + offset);
        if (st != FO_STATUS_OK) {
            fo_secure_zero(prev, FO_BLOCK_SIZE);
            fo_secure_zero(block, FO_BLOCK_SIZE);
            return st;
        }
        memcpy(prev, output + offset, FO_BLOCK_SIZE);
    }

    fo_secure_zero(prev,  FO_BLOCK_SIZE);
    fo_secure_zero(block, FO_BLOCK_SIZE);
    return FO_STATUS_OK;
}

/* ─── HMAC Integrity Layer ───────────────────────────────────────────────── */

/*
 * fo_hmac_compute — Compute a simplified HMAC-like digest over data.
 */
static fo_status_t fo_hmac_compute(fo_hmac_ctx_t *ctx,
                                    const fo_byte_t *key, size_t key_len,
                                    const fo_byte_t *data, size_t data_len) {
    if (!ctx || !key || !data) return FO_STATUS_ERR_HMAC;

    /* Initialize padding */
    fo_secure_zero(ctx->key_pad, sizeof(ctx->key_pad));
    memcpy(ctx->key_pad, key, (key_len < sizeof(ctx->key_pad)) ? key_len : sizeof(ctx->key_pad));

    /* Inner hash simulation */
    fo_word_t h[8] = {
        0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
        0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
    };

    for (size_t i = 0; i < data_len; i++) {
        fo_word_t byte_val = (fo_word_t)(data[i] ^ ctx->key_pad[i % sizeof(ctx->key_pad)]);
        h[i % 8] ^= fo_rotate32(h[(i + 1) % 8] + byte_val, 7);
        h[(i + 3) % 8] = fo_mix_word(h[(i + 3) % 8] ^ h[i % 8]);
    }

    /* Finalize digest */
    for (int i = 0; i < 8; i++) {
        ctx->digest[i * 4 + 0] = (fo_byte_t)(h[i] >> 24);
        ctx->digest[i * 4 + 1] = (fo_byte_t)(h[i] >> 16);
        ctx->digest[i * 4 + 2] = (fo_byte_t)(h[i] >>  8);
        ctx->digest[i * 4 + 3] = (fo_byte_t)(h[i]);
    }

    ctx->message_len = (fo_u64_t)data_len;
    ctx->finalized   = 1;
    return FO_STATUS_OK;
}

/* ─── Session Management ─────────────────────────────────────────────────── */

/*
 * fo_session_create — Allocate and initialize a new secure session.
 */
static fo_status_t fo_session_create(fo_kernel_t *kernel,
                                      const fo_byte_t *key,
                                      const fo_byte_t *iv,
                                      fo_session_t **out_session) {
    if (!kernel || kernel->active_sessions >= FO_MAX_SESSIONS) {
        return FO_STATUS_ERR_SESSION;
    }

    /* Find a free session slot */
    fo_session_t *sess = NULL;
    for (int i = 0; i < FO_MAX_SESSIONS; i++) {
        if (!kernel->sessions[i].active) {
            sess = &kernel->sessions[i];
            break;
        }
    }
    if (!sess) return FO_STATUS_ERR_SESSION;

    fo_secure_zero(sess, sizeof(fo_session_t));

    /* Allocate key context */
    fo_key_ctx_t *kctx = (fo_key_ctx_t *)calloc(1, sizeof(fo_key_ctx_t));
    if (!kctx) return FO_STATUS_ERR_MEMORY;

    fo_status_t st = fo_key_expand(kctx, key, FO_KEY_SIZE);
    if (st != FO_STATUS_OK) {
        fo_secure_zero(kctx, sizeof(fo_key_ctx_t));
        free(kctx);
        return st;
    }

    sess->cipher.key_ctx = kctx;
    memcpy(sess->cipher.iv, iv, FO_BLOCK_SIZE);
    memcpy(sess->cipher.state, iv, FO_BLOCK_SIZE);

    /* Generate a deterministic session token from key + iv */
    for (int i = 0; i < FO_SESSION_TOKEN_LEN; i++) {
        sess->token[i] = key[i % FO_KEY_SIZE] ^ iv[i % FO_BLOCK_SIZE] ^ (fo_byte_t)(i * 0xA5);
    }

    sess->session_id = ++kernel->total_sessions_created;
    sess->created_at = time(NULL);
    sess->last_used  = sess->created_at;
    sess->active     = 1;
    kernel->active_sessions++;

    if (out_session) *out_session = sess;
    return FO_STATUS_OK;
}

/*
 * fo_session_destroy — Securely terminate and wipe a session.
 */
static void fo_session_destroy(fo_kernel_t *kernel, fo_session_t *sess) {
    if (!kernel || !sess || !sess->active) return;

    if (sess->cipher.key_ctx) {
        fo_secure_zero(sess->cipher.key_ctx, sizeof(fo_key_ctx_t));
        free(sess->cipher.key_ctx);
        sess->cipher.key_ctx = NULL;
    }

    fo_secure_zero(sess, sizeof(fo_session_t));
    kernel->active_sessions--;
}

/* ─── Kernel Lifecycle ───────────────────────────────────────────────────── */

/*
 * fo_kernel_init — Initialize the Final Override kernel.
 */
static fo_status_t fo_kernel_init(fo_kernel_t *kernel) {
    if (!kernel) return FO_STATUS_ERR_INIT;

    fo_secure_zero(kernel, sizeof(fo_kernel_t));
    snprintf(kernel->build_tag, sizeof(kernel->build_tag),
             "FO-%d.%d.%d-OSXCOM",
             FO_VERSION_MAJOR, FO_VERSION_MINOR, FO_VERSION_PATCH);

    kernel->kernel_ready = 1;
    return FO_STATUS_OK;
}

/*
 * fo_kernel_shutdown — Terminate the kernel and wipe all state.
 */
static void fo_kernel_shutdown(fo_kernel_t *kernel) {
    if (!kernel) return;

    for (int i = 0; i < FO_MAX_SESSIONS; i++) {
        if (kernel->sessions[i].active) {
            fo_session_destroy(kernel, &kernel->sessions[i]);
        }
    }

    fo_secure_zero(kernel, sizeof(fo_kernel_t));
}

/* ─── Diagnostic Output ──────────────────────────────────────────────────── */

static void fo_print_hex(const char *label, const fo_byte_t *data, size_t len) {
    printf("  %-20s : ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
        if ((i + 1) % 16 == 0 && i + 1 < len) printf("\n                         ");
    }
    printf("\n");
}

static void fo_print_banner(void) {
    printf("\n");
    printf("  ╔══════════════════════════════════════════════════════════╗\n");
    printf("  ║          OSXCOMMUNITY — FINAL OVERRIDE KERNEL           ║\n");
    printf("  ║              Low-Level Security Core v%d.%d.%d            ║\n",
           FO_VERSION_MAJOR, FO_VERSION_MINOR, FO_VERSION_PATCH);
    printf("  ║          © Osxcommunity — All Rights Reserved           ║\n");
    printf("  ╚══════════════════════════════════════════════════════════╝\n");
    printf("\n");
}

/* ─── Entry Point ────────────────────────────────────────────────────────── */

int main(void) {
    fo_print_banner();

    /* ── 1. Kernel initialization ── */
    fo_kernel_t kernel;
    fo_status_t status = fo_kernel_init(&kernel);
    if (status != FO_STATUS_OK) {
        fprintf(stderr, "[FATAL] Kernel initialization failed. Code: 0x%02X\n", status);
        return EXIT_FAILURE;
    }
    printf("[KERNEL]  Build tag     : %s\n", kernel.build_tag);
    printf("[KERNEL]  Status        : READY\n\n");

    /* ── 2. Define master key and IV ── */
    fo_byte_t master_key[FO_KEY_SIZE] = {
        0x60, 0x3D, 0xEB, 0x10, 0x15, 0xCA, 0x71, 0xBE,
        0x2B, 0x73, 0xAE, 0xF0, 0x85, 0x7D, 0x77, 0x81,
        0x1F, 0x35, 0x2C, 0x07, 0x3B, 0x61, 0x08, 0xD7,
        0x2D, 0x98, 0x10, 0xA3, 0x09, 0x14, 0xDF, 0xF4
    };

    fo_byte_t iv[FO_BLOCK_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };

    fo_print_hex("Master Key", master_key, FO_KEY_SIZE);
    fo_print_hex("IV", iv, FO_BLOCK_SIZE);
    printf("\n");

    /* ── 3. Session creation ── */
    fo_session_t *session = NULL;
    status = fo_session_create(&kernel, master_key, iv, &session);
    if (status != FO_STATUS_OK) {
        fprintf(stderr, "[FATAL] Session creation failed. Code: 0x%02X\n", status);
        fo_kernel_shutdown(&kernel);
        return EXIT_FAILURE;
    }
    printf("[SESSION] ID            : %u\n", session->session_id);
    fo_print_hex("Token", session->token, 32);
    printf("\n");

    /* ── 4. Cipher pipeline demonstration ── */
    fo_byte_t plaintext[FO_BLOCK_SIZE * 2] = {
        0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96,
        0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A,
        0xAE, 0x2D, 0x8A, 0x57, 0x1E, 0x03, 0xAC, 0x9C,
        0x9E, 0xB7, 0x6F, 0xAC, 0x45, 0xAF, 0x8E, 0x51
    };

    fo_byte_t ciphertext[FO_BLOCK_SIZE * 2];
    fo_secure_zero(ciphertext, sizeof(ciphertext));

    status = fo_cbc_encrypt(&session->cipher, plaintext, ciphertext, sizeof(plaintext));
    if (status != FO_STATUS_OK) {
        fprintf(stderr, "[FATAL] Encryption failed. Code: 0x%02X\n", status);
        fo_session_destroy(&kernel, session);
        fo_kernel_shutdown(&kernel);
        return EXIT_FAILURE;
    }

    fo_print_hex("Plaintext", plaintext, sizeof(plaintext));
    fo_print_hex("Ciphertext", ciphertext, sizeof(ciphertext));
    printf("\n");

    /* ── 5. HMAC integrity verification ── */
    status = fo_hmac_compute(&session->hmac,
                              master_key, FO_KEY_SIZE,
                              ciphertext, sizeof(ciphertext));
    if (status != FO_STATUS_OK) {
        fprintf(stderr, "[FATAL] HMAC computation failed. Code: 0x%02X\n", status);
        fo_session_destroy(&kernel, session);
        fo_kernel_shutdown(&kernel);
        return EXIT_FAILURE;
    }

    fo_print_hex("HMAC Digest", session->hmac.digest, FO_HMAC_DIGEST_LEN);
    printf("\n");

    /* ── 6. Kernel telemetry ── */
    printf("[TELEMETRY] Blocks processed  : %llu\n",
           (unsigned long long)session->cipher.blocks_processed);
    printf("[TELEMETRY] Bytes encrypted   : %llu\n",
           (unsigned long long)session->cipher.bytes_encrypted);
    printf("[TELEMETRY] Active sessions   : %u\n", kernel.active_sessions);
    printf("\n");

    /* ── 7. Secure teardown ── */
    fo_secure_zero(master_key, FO_KEY_SIZE);
    fo_secure_zero(plaintext,  sizeof(plaintext));

    fo_session_destroy(&kernel, session);
    fo_kernel_shutdown(&kernel);

    printf("[KERNEL]  Shutdown complete. All sensitive material wiped.\n\n");
    return EXIT_SUCCESS;
}
