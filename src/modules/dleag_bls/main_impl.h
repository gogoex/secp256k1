/**********************************************************************
 * Copyright (c) 2020-2024 tecnovert                                       *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* secp256k1 <-> BLS12-381 G1 DLEAG.
 *
 * A copy of src/modules/dleag/main_impl.h with the ed25519 track replaced by a
 * BLS12-381 G1 track and as little else changed as possible, so the two files
 * can be reviewed side by side. Helpers that do not touch ed25519 are reused
 * from the dleag module (dleag_sig_hash, the ECDSA-gen functions,
 * get_sc_secp256k1, hash_sc_secp256k1, secp256k1_ge_neg_inplace,
 * secp256k1_raise_point_encode), which this module therefore requires.
 *
 * BLS scalars are big-endian throughout, so the reverse32 calls the ed25519
 * code needs for libsodium's little-endian scalars are gone. */

#ifndef SECP256K1_DLEAG_BLS_MAIN
#define SECP256K1_DLEAG_BLS_MAIN

#include "../../../include/secp256k1_dleag_bls.h"
#include "../../../include/secp256k1_bls12_381.h"

/* Mirrors ed25519_sign_gen: x is the BE secret, the nonce and challenge are
 * SHA512 outputs reduced mod r, sig = R(48) || s(32, BE). */
static int dbls_bls_sign_gen(
    unsigned char *sig,
    const unsigned char *msg,
    size_t mlen,
    const unsigned char *seckey,
    const unsigned char *gen) {
    secp256k1_bls_point genj, P, R;
    secp256k1_bls_scalar sc, sc_nonce, sc_hram;
    crypto_hash_sha512_state hs;
    unsigned char pk[48], az[64], nonce[64], hram[64];

    if (!secp256k1_bls_scalar_set_b32(&sc, seckey) ||
        sodium_is_zero(seckey, 30)) { /* skip lsb to raise min value */
        return 0;
    }

    if (!secp256k1_bls_point_parse(&genj, gen)) {
        return 0;
    }

    secp256k1_bls_point_mul(&P, &genj, &sc);

    crypto_hash_sha512(az, seckey, 32);
    crypto_hash_sha512_init(&hs);
    crypto_hash_sha512_update(&hs, az + 32, 32);
    /* Bind the generator: without it, two signatures over the same (key,
       message) under different generators share a nonce and s1 - s2 =
       (h1 - h2) * sc recovers the key. */
    crypto_hash_sha512_update(&hs, gen, 48);
    crypto_hash_sha512_update(&hs, msg, mlen);
    crypto_hash_sha512_final(&hs, nonce);

    secp256k1_bls_scalar_reduce64(&sc_nonce, nonce);
    secp256k1_bls_point_mul(&R, &genj, &sc_nonce);
    secp256k1_bls_point_serialize(sig, &R);

    secp256k1_bls_point_serialize(pk, &P); /* sig has no room for the temporary pk */

    crypto_hash_sha512_init(&hs);
    crypto_hash_sha512_update(&hs, sig, 48);
    crypto_hash_sha512_update(&hs, pk, 48);
    crypto_hash_sha512_update(&hs, msg, mlen);
    crypto_hash_sha512_final(&hs, hram);
    secp256k1_bls_scalar_reduce64(&sc_hram, hram);

    secp256k1_bls_scalar_mul(&sc_hram, &sc_hram, &sc);
    secp256k1_bls_scalar_add(&sc_hram, &sc_hram, &sc_nonce);
    secp256k1_bls_scalar_get_b32(sig + 48, &sc_hram);

    sodium_memzero(&sc, sizeof sc);
    sodium_memzero(&sc_nonce, sizeof sc_nonce);
    sodium_memzero(az, sizeof az);
    sodium_memzero(nonce, sizeof nonce);

    return 1;
}

/* Mirrors ed25519_verify_gen */
static int dbls_bls_verify_gen(
    const unsigned char *sig,
    const unsigned char *msg,
    size_t mlen,
    const unsigned char *pubkey,
    const unsigned char *gen) {
    crypto_hash_sha512_state hs;
    secp256k1_bls_point genj, P, R, Q;
    secp256k1_bls_scalar sc_s, sc_hram;
    unsigned char rcheck[48], hram[64];

    if (!secp256k1_bls_scalar_set_b32(&sc_s, sig + 48)) {
        return 0;
    }
    /* Parsing rejects non-canonical encodings, points off the curve or outside
       the prime-order subgroup, and infinity (the small order checks) */
    if (!secp256k1_bls_point_parse(&R, sig)) {
        return 0;
    }
    if (!secp256k1_bls_point_parse(&P, pubkey)) {
        return 0;
    }
    if (!secp256k1_bls_point_parse(&genj, gen)) {
        return 0;
    }

    crypto_hash_sha512_init(&hs);
    crypto_hash_sha512_update(&hs, sig, 48);
    crypto_hash_sha512_update(&hs, pubkey, 48);
    crypto_hash_sha512_update(&hs, msg, mlen);
    crypto_hash_sha512_final(&hs, hram);
    secp256k1_bls_scalar_reduce64(&sc_hram, hram);
    secp256k1_bls_point_mul(&R, &P, &sc_hram);
    secp256k1_bls_point_mul(&Q, &genj, &sc_s);

    secp256k1_bls_point_sub(&R, &Q, &R);

    secp256k1_bls_point_serialize(rcheck, &R);

    return sodium_memcmp(sig, rcheck, 48) == 0 ? 1 : 0;
}


size_t secp256k1_bls_dleag_size(size_t n_bits) {
    return 33 + 48 +    /* 2 pubkeys */
           64 + 80 +    /* 2 signatures */
           64 + 209 * n_bits;
}

SECP256K1_INLINE static int get_sc_bls(secp256k1_bls_scalar *sc, const secp256k1_hash_ctx *hash_ctx, secp256k1_rfc6979_hmac_sha256 *rng) {
    unsigned char out[32];
    do {
        secp256k1_rfc6979_hmac_sha256_generate(hash_ctx, rng, out, 32);
        out[0] &= 0x7f; /* Clear top bit */
    } while (!secp256k1_bls_scalar_set_b32(sc, out));
    return 1;
}

SECP256K1_INLINE static int hash_sc_bls(secp256k1_bls_scalar *sc, const secp256k1_hash_ctx *hash_ctx, const unsigned char *bytes) {
    size_t i;
    secp256k1_sha256 sha256_en;
    unsigned char out[32];
    memcpy(out, bytes, 32);
    for (i = 0; i < 1000; ++i) {
        out[0] &= 0x7f; /* Clear top bit */
        if (secp256k1_bls_scalar_set_b32(sc, out)) {
            return 1;
        }
        secp256k1_sha256_initialize(&sha256_en);
        secp256k1_sha256_write(hash_ctx, &sha256_en, out, 32);
        secp256k1_sha256_finalize(hash_ctx, &sha256_en, out);
    }
    return 0;
}

SECP256K1_INLINE static int bls_decode_check_scalar(secp256k1_bls_scalar *sc, const unsigned char *p) {
    /* Input BE */
    if (!secp256k1_bls_scalar_set_b32(sc, p) ||
        sodium_is_zero(p, 30)) { /* skip lsb to raise min value */
        return 0;
    }
    return 1;
}

#ifdef SECP256K1_BIG_ENDIAN
#define BE32(x) (x)
#else
#define BE32(p) ((((p) & 0xFF) << 24) | (((p) & 0xFF00) << 8) | (((p) & 0xFF0000) >> 8) | (((p) & 0xFF000000) >> 24))
#endif

/* dleag_hash with a 48-byte bK when hashing a G1 point */
SECP256K1_INLINE static void dleag_bls_hash(
    unsigned char *out,
    const secp256k1_hash_ctx *hash_ctx,
    const unsigned char *preimage,
    const unsigned char *bJ, size_t len_j,
    const unsigned char *bK, size_t len_k,
    size_t i, size_t j) {
    uint32_t ring = BE32((uint32_t)i);
    uint32_t epos = BE32((uint32_t)j);
    secp256k1_sha256 sha256_en;
    secp256k1_sha256_initialize(&sha256_en);
    secp256k1_sha256_write(hash_ctx, &sha256_en, preimage, 32);
    secp256k1_sha256_write(hash_ctx, &sha256_en, bJ, len_j);
    secp256k1_sha256_write(hash_ctx, &sha256_en, bK, len_k);
    secp256k1_sha256_write(hash_ctx, &sha256_en, (unsigned char*)&ring, 4);
    secp256k1_sha256_write(hash_ctx, &sha256_en, (unsigned char*)&epos, 4);
    secp256k1_sha256_finalize(hash_ctx, &sha256_en, out);
}

#undef BE32

/* 2^i as a BLS scalar */
SECP256K1_INLINE static void bls_scalar_pow2(secp256k1_bls_scalar *sc, size_t i) {
    unsigned char b[32];
    int ret;
    memset(b, 0, 32);
    b[31 - (i / 8)] |= (1 << (i % 8));
    ret = secp256k1_bls_scalar_set_b32(sc, b);
    VERIFY_CHECK(ret);
    (void)ret;
}

static int secp256k1_dleag_bls_prove(
    const secp256k1_context *ctx,
    unsigned char *proof_out,
    size_t *proof_len,
    const unsigned char *key,
    size_t n_bits,
    const unsigned char *nonce,
    const secp256k1_generator *gen_s_a,
    const secp256k1_generator *gen_s_b,
    const unsigned char *gen_e_a,
    const unsigned char *gen_e_b,
    const unsigned char *msg32) {
    size_t i, j;
    secp256k1_rfc6979_hmac_sha256 rng;
    unsigned char rngseed[32 + 33 + 48];
    unsigned char tmp_bytes[48];
    unsigned char preimage_hash[32], J_hash[32], K_hash[32];
    secp256k1_gej gej_gen_s_a, gej_gen_s_b;
    secp256k1_bls_point gej_gen_e_a, gej_gen_e_b;
    secp256k1_ge s_pt;
    secp256k1_scalar ss;
    int overflow = 0;
    secp256k1_sha256 hash_state, hash_J, hash_K;
    secp256k1_scalar r[256];
    secp256k1_scalar sum_r;
    secp256k1_scalar sv1, sv2;
    secp256k1_bls_scalar s[256];
    secp256k1_bls_scalar sum_s;
    secp256k1_bls_scalar ev1, ev2;
    secp256k1_bls_scalar bls_sc_zero, bls_sc_one;
    secp256k1_gej C_G[256];
    secp256k1_gej spj1, spj2;
    const secp256k1_scalar *ps;
    const secp256k1_bls_scalar *pe;
    secp256k1_bls_point C_B[256];
    secp256k1_bls_point ep1, ep2;
    secp256k1_scalar sc_j[256];
    secp256k1_bls_scalar sc_k[256];
    secp256k1_scalar sc_a[256 * 2];
    secp256k1_bls_scalar sc_b[256 * 2];
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(proof_out != NULL);
    ARG_CHECK(proof_len != NULL);
    ARG_CHECK(key != NULL);
    ARG_CHECK(n_bits >= 1 && n_bits <= 252);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(gen_s_a != NULL);
    ARG_CHECK(gen_s_b != NULL);
    ARG_CHECK(gen_e_a != NULL);
    ARG_CHECK(gen_e_b != NULL);

    if (*proof_len < secp256k1_bls_dleag_size(n_bits)) {
        return 0;
    }

    /* The proof covers bits 0..n_bits-1 only, reject a key with higher bits */
    for (i = n_bits; i < 256; ++i) {
        if (key[31 - (i / 8)] & (1 << (i % 8))) {
            return 0;
        }
    }

    secp256k1_generator_load(&s_pt, gen_s_a);
    secp256k1_gej_set_ge(&gej_gen_s_a, &s_pt);
    secp256k1_generator_load(&s_pt, gen_s_b);
    secp256k1_gej_set_ge(&gej_gen_s_b, &s_pt);

    if (!secp256k1_bls_point_parse(&gej_gen_e_a, gen_e_a) ||
        !secp256k1_bls_point_parse(&gej_gen_e_b, gen_e_b)) {
        return 0;
    }

    /* s_pk = GSA * key */
    secp256k1_scalar_set_b32(&ss, key, &overflow);
    if (overflow ||
        secp256k1_scalar_is_zero(&ss)) {
        return 0;
    }
    if (!secp256k1_raise_point_encode(ctx, proof_out, &gej_gen_s_a, &ss)) {
        return 0;
    }
    secp256k1_scalar_clear(&ss);

    /* e_pk = GEA * key */
    if (!secp256k1_bls_scalar_set_b32(&ev1, key)) {
        return 0;
    }
    secp256k1_bls_point_mul(&ep1, &gej_gen_e_a, &ev1);
    secp256k1_bls_point_serialize(proof_out + 33, &ep1);
    sodium_memzero(&ev1, sizeof ev1);

    /* Include signatures to prove points are unblinded */
    {
    secp256k1_ecdsa_recoverable_signature sig;
    int rec = -1;
    dleag_sig_hash(hash_ctx, preimage_hash, msg32);
    if (!secp256k1_ecdsa_sign_recoverable_gen(ctx, &sig, preimage_hash, key, NULL, NULL, gen_s_a) ||
        !secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, proof_out + 81, &rec, &sig)) {
        return 0;
    }
    if (!dbls_bls_sign_gen(proof_out + 81 + 64, preimage_hash, 32, key, gen_e_a)) {
        return 0;
    }
    }

    /* Seed csprng */
    memcpy(rngseed, nonce, 32);
    memcpy(rngseed + 32, proof_out, 33 + 48);
    secp256k1_rfc6979_hmac_sha256_initialize(hash_ctx, &rng, rngseed, 32 + 33 + 48);

    memset(tmp_bytes, 0, 32);
    if (!secp256k1_bls_scalar_set_b32(&bls_sc_zero, tmp_bytes)) {
        return 0;
    }
    tmp_bytes[31] = 1;
    if (!secp256k1_bls_scalar_set_b32(&bls_sc_one, tmp_bytes)) {
        return 0;
    }

    /* Set the last r and s so they sum to 0 when weighted by bit position */
    secp256k1_scalar_set_int(&sum_r, 0);
    sum_s = bls_sc_zero;
    for (i = 0; i < n_bits-1; ++i) {
        if (!get_sc_secp256k1(&r[i], hash_ctx, &rng) ||
            !get_sc_bls(&s[i], hash_ctx, &rng)) {
            return 0;
        }

        ev1 = s[i];

        secp256k1_scalar_cmov(&sv1, &r[i], 1);
        if (i > 0) {
            secp256k1_scalar_clear(&ss);
            secp256k1_scalar_cadd_bit(&ss, i, 1);
            secp256k1_scalar_mul(&sv1, &sv1, &ss);

            bls_scalar_pow2(&ev2, i);
            secp256k1_bls_scalar_mul(&ev1, &ev1, &ev2);
        }
        secp256k1_scalar_add(&sum_r, &sum_r, &sv1);
        secp256k1_bls_scalar_add(&sum_s, &ev1, &sum_s);
    }

    /* r[n - 1] =  -r * inverse_mod(2^(n-1)) */
    secp256k1_scalar_negate(&sv1, &sum_r);
    memset(tmp_bytes, 0, 32);
    i = n_bits-1;
    tmp_bytes[31 - (i / 8)] |= (1 << (i % 8));
    secp256k1_scalar_set_b32(&ss, tmp_bytes, &overflow);
    secp256k1_scalar_inverse(&sv2, &ss);
    secp256k1_scalar_mul(&r[i], &sv1, &sv2);

    /* s[n - 1] =  -s * inverse_mod(2^(n-1)) */
    secp256k1_bls_scalar_negate(&ev1, &sum_s);

    bls_scalar_pow2(&ev2, i);
    secp256k1_bls_scalar_inverse(&ev2, &ev2);
    secp256k1_bls_scalar_mul(&s[i], &ev1, &ev2);

    secp256k1_sha256_initialize(&hash_state);
    secp256k1_sha256_write(hash_ctx, &hash_state, proof_out, 33);
    secp256k1_sha256_write(hash_ctx, &hash_state, proof_out + 33, 48);

    /* Create the commitment points */
    for (i = 0; i < n_bits; ++i) {
        int xi = key[31 - (i / 8)] & (1 << (i % 8));
        ps = xi ? &secp256k1_scalar_one : &secp256k1_scalar_zero;
        secp256k1_ecmult(&spj1, &gej_gen_s_a, ps, &secp256k1_scalar_zero);
        secp256k1_ecmult(&spj2, &gej_gen_s_b, &r[i], &secp256k1_scalar_zero);
        secp256k1_ge_set_gej(&s_pt, &spj2);
        secp256k1_gej_add_ge(&C_G[i], &spj1, &s_pt);

        if (!secp256k1_gej_serialize(ctx, tmp_bytes, &C_G[i])) {
            return 0;
        }
        secp256k1_sha256_write(hash_ctx, &hash_state, tmp_bytes, 33);

        pe = xi ? &bls_sc_one : &bls_sc_zero;
        secp256k1_bls_point_mul(&ep1, &gej_gen_e_a, pe);
        secp256k1_bls_point_mul(&ep2, &gej_gen_e_b, &s[i]);

        secp256k1_bls_point_add(&C_B[i], &ep1, &ep2);
        secp256k1_bls_point_serialize(tmp_bytes, &C_B[i]);
        secp256k1_sha256_write(hash_ctx, &hash_state, tmp_bytes, 48);
    }

    secp256k1_sha256_finalize(hash_ctx, &hash_state, preimage_hash);

    secp256k1_sha256_initialize( &hash_J);
    secp256k1_sha256_initialize(&hash_K);

    for (i = 0; i < n_bits; ++i) {
        unsigned char bJ[33];
        unsigned char bK[48];
        size_t xi = key[31 - (i / 8)] & (1 << (i % 8)) ? 1 : 0;
        if (!get_sc_secp256k1(&sc_j[i], hash_ctx, &rng) ||
            !get_sc_bls(&sc_k[i], hash_ctx, &rng)) {
            return 0;
        }
        if (!secp256k1_raise_point_encode(ctx, bJ, &gej_gen_s_b, &sc_j[i])) {
            return 0;
        }
        secp256k1_bls_point_mul(&ep1, &gej_gen_e_b, &sc_k[i]);
        secp256k1_bls_point_serialize(bK, &ep1);
        for (j = xi + 1; j < 2; ++j) {
            secp256k1_scalar ej;
            secp256k1_bls_scalar ek;
            dleag_bls_hash(tmp_bytes, hash_ctx, preimage_hash, bJ, 33, bK, 48, i, j);

            if (!hash_sc_secp256k1(&ej, hash_ctx, tmp_bytes) ||
                !hash_sc_bls(&ek, hash_ctx, tmp_bytes)) {
                return 0;
            }
            if (!get_sc_secp256k1(&sc_a[i * 2 + j], hash_ctx, &rng) ||
                !get_sc_bls(&sc_b[i * 2 + j], hash_ctx, &rng)) {
                return 0;
            }

            /* j == 1 */
            /* J = HG * a[i * 2 + j] - (C_G[i] - G) * ej */
            secp256k1_ecmult(&spj1, &gej_gen_s_b, &sc_a[i * 2 + j], &secp256k1_scalar_zero);
            secp256k1_ge_set_gej(&s_pt, &gej_gen_s_a);
            secp256k1_ge_neg_inplace(&s_pt);
            secp256k1_gej_add_ge(&spj2, &C_G[i], &s_pt);
            secp256k1_ecmult(&spj2, &spj2, &ej, &secp256k1_scalar_zero);
            secp256k1_ge_set_gej(&s_pt, &spj2);
            secp256k1_ge_neg_inplace(&s_pt);
            secp256k1_gej_add_ge_var(&spj2, &spj1, &s_pt, NULL); /* s_pt is infinity when C_G[i] == G */
            if (!secp256k1_gej_serialize(ctx, bJ, &spj2)) {
                return 0;
            }

            /* K = HB * b[i * 2 + j]) - (C_B[i] - B) * ek */
            secp256k1_bls_point_mul(&ep1, &gej_gen_e_b, &sc_b[i * 2 + j]);
            secp256k1_bls_point_sub(&ep2, &C_B[i], &gej_gen_e_a);
            secp256k1_bls_point_mul(&ep2, &ep2, &ek);
            secp256k1_bls_point_sub(&ep2, &ep1, &ep2);
            secp256k1_bls_point_serialize(bK, &ep2);
        }
        secp256k1_sha256_write(hash_ctx, &hash_J, bJ, 33);
        secp256k1_sha256_write(hash_ctx, &hash_K, bK, 48);
    }
    secp256k1_sha256_finalize(hash_ctx, &hash_J, J_hash);
    secp256k1_sha256_finalize(hash_ctx, &hash_K, K_hash);


    /* Sign loop */
    for (i = 0; i < n_bits; ++i) {
        secp256k1_scalar ej;
        secp256k1_bls_scalar ek;
        unsigned char bJ[33];
        unsigned char bK[48];
        size_t xi = key[31 - (i / 8)] & (1 << (i % 8)) ? 1 : 0;
        dleag_bls_hash(tmp_bytes, hash_ctx, preimage_hash, J_hash, 32, K_hash, 32, i, 0);
        if (!hash_sc_secp256k1(&ej, hash_ctx, tmp_bytes) ||
            !hash_sc_bls(&ek, hash_ctx, tmp_bytes)) {
            return 0;
        }
        for (j = 0; j < xi; ++j) {
            if (!get_sc_secp256k1(&sc_a[i * 2 + j], hash_ctx, &rng) ||
                !get_sc_bls(&sc_b[i * 2 + j], hash_ctx, &rng)) {
                return 0;
            }

            /* j == 0 */
            /* J = HG * a[i * 2 + j] - C_G[i] * ej */
            secp256k1_ecmult(&spj1, &gej_gen_s_b, &sc_a[i * 2 + j], &secp256k1_scalar_zero);
            secp256k1_ecmult(&spj2, &C_G[i], &ej, &secp256k1_scalar_zero);
            secp256k1_ge_set_gej(&s_pt, &spj2);
            secp256k1_ge_neg_inplace(&s_pt);
            secp256k1_gej_add_ge(&spj2, &spj1, &s_pt);
            if (!secp256k1_gej_serialize(ctx, bJ, &spj2)) {
                return 0;
            }

            /* K = HB * b[i * 2 + j] - C_B[i] * ek */
            secp256k1_bls_point_mul(&ep1, &gej_gen_e_b, &sc_b[i * 2 + j]);
            secp256k1_bls_point_mul(&ep2, &C_B[i], &ek);
            secp256k1_bls_point_sub(&ep2, &ep1, &ep2);
            secp256k1_bls_point_serialize(bK, &ep2);

            dleag_bls_hash(tmp_bytes, hash_ctx, preimage_hash, bJ, 33, bK, 48, i, j + 1);
            if (!hash_sc_secp256k1(&ej, hash_ctx, tmp_bytes) ||
                !hash_sc_bls(&ek, hash_ctx, tmp_bytes)) {
                return 0;
            }
        }

        /* Close the loop
         * a[i * 2 + xi] = sc_j[i] + (ej * r[i])
         * b[i * 2 + xi] = sc_k[i] + (ek * s[i])
         */
        secp256k1_scalar_mul(&sv1, &ej, &r[i]);
        secp256k1_scalar_add(&sc_a[i * 2 + xi], &sc_j[i], &sv1);

        secp256k1_bls_scalar_mul(&ev1, &ek, &s[i]);
        secp256k1_bls_scalar_add(&sc_b[i * 2 + xi], &sc_k[i], &ev1);
    }

    *proof_len = 33 + 48 + 64 + 80;
    for (i = 0; i < n_bits; ++i) {
        if (!secp256k1_gej_serialize(ctx, proof_out + *proof_len, &C_G[i])) {
            return 0;
        }
        *proof_len += 33;
    }
    for (i = 0; i < n_bits; ++i) {
        secp256k1_bls_point_serialize(proof_out + *proof_len, &C_B[i]);
        *proof_len += 48;
    }
    memcpy(proof_out + *proof_len, J_hash, 32); *proof_len += 32;
    memcpy(proof_out + *proof_len, K_hash, 32); *proof_len += 32;
    for (i = 0; i < n_bits; ++i) {
        secp256k1_scalar_get_b32(proof_out + *proof_len, &sc_a[i * 2 + 0]);
        *proof_len += 32;
    }
    for (i = 0; i < n_bits; ++i) {
        secp256k1_scalar_get_b32(proof_out + *proof_len, &sc_a[i * 2 + 1]);
        *proof_len += 32;
    }
    for (i = 0; i < n_bits; ++i) {
        secp256k1_bls_scalar_get_b32(proof_out + *proof_len, &sc_b[i * 2 + 0]);
        *proof_len += 32;
    }
    for (i = 0; i < n_bits; ++i) {
        secp256k1_bls_scalar_get_b32(proof_out + *proof_len, &sc_b[i * 2 + 1]);
        *proof_len += 32;
    }

    return 1;
}

/* n_bits is a parameter so the tests can use short proofs, the public
 * secp256k1_bls_dleag_verify fixes it at 252 like secp256k1_dleag_verify. */
static int secp256k1_dleag_bls_verify(
    const secp256k1_context *ctx,
    const unsigned char *proof,
    size_t proof_len,
    size_t n_bits,
    const secp256k1_generator *gen_s_a,
    const secp256k1_generator *gen_s_b,
    const unsigned char *gen_e_a,
    const unsigned char *gen_e_b,
    const unsigned char *msg32) {
    size_t i, j;
    int overflow;
    secp256k1_gej gej_gen_s_a, gej_gen_s_b;
    secp256k1_bls_point gej_gen_e_a, gej_gen_e_b;
    secp256k1_ge s_pt;
    secp256k1_gej C_G[256];
    secp256k1_bls_point C_B[256];
    secp256k1_sha256 hash_state, hash_J, hash_K;
    secp256k1_gej sumG;
    secp256k1_bls_point sumB;
    unsigned char tmp_bytes[48];
    unsigned char preimage_hash[32], J_hash[32], K_hash[32];
    const unsigned char *pJ_hash, *pK_hash, *p_proof_a0, *p_proof_a1, *p_proof_b0, *p_proof_b1;
    secp256k1_gej spj1, spj2;
    secp256k1_bls_point ep1, ep2;
    size_t ofs = 0;
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(proof != NULL);
    ARG_CHECK(n_bits >= 1 && n_bits <= 252);
    ARG_CHECK(gen_s_a != NULL);
    ARG_CHECK(gen_s_b != NULL);
    ARG_CHECK(gen_e_a != NULL);
    ARG_CHECK(gen_e_b != NULL);

    if (proof_len != secp256k1_bls_dleag_size(n_bits)) {
        return 0;
    }

    secp256k1_generator_load(&s_pt, gen_s_a);
    secp256k1_gej_set_ge(&gej_gen_s_a, &s_pt);
    secp256k1_generator_load(&s_pt, gen_s_b);
    secp256k1_gej_set_ge(&gej_gen_s_b, &s_pt);

    if (!secp256k1_bls_point_parse(&gej_gen_e_a, gen_e_a) ||
        !secp256k1_bls_point_parse(&gej_gen_e_b, gen_e_b)) {
        return 0;
    }

    /* Verify points are unblinded */
    {
    secp256k1_pubkey spk;
    secp256k1_ecdsa_signature sig;
    dleag_sig_hash(hash_ctx, preimage_hash, msg32);
    if (!secp256k1_ec_pubkey_parse(ctx, &spk, proof, 33) ||
        !secp256k1_ecdsa_signature_parse_compact(ctx, &sig, proof + 81) ||
        !secp256k1_ecdsa_verify_gen(ctx, &sig, preimage_hash, &spk, gen_s_a)) {
        return 0;
    }
    if (!dbls_bls_verify_gen(proof + 81 + 64, preimage_hash, 32, proof + 33, gen_e_a)) {
        return 0;
    }
    }

    /* Start the preimage hash */
    secp256k1_sha256_initialize(&hash_state);
    secp256k1_sha256_write(hash_ctx, &hash_state, proof, 33);
    secp256k1_sha256_write(hash_ctx, &hash_state, proof + 33, 48);

    /* Verify the weighted commitments sum to the points */
    secp256k1_gej_set_infinity(&sumG);
    secp256k1_bls_point_set_infinity(&sumB);

    ofs = 81 + 64 + 80;
    for (i = 0; i < n_bits; ++i) {
        secp256k1_ge ge;
        secp256k1_gej sQ;
        secp256k1_bls_point eQ;
        secp256k1_scalar scs;
        secp256k1_bls_scalar sce;
        const unsigned char *sp = proof + ofs + i * 33;
        const unsigned char *ep = proof + ofs + n_bits * 33 + i * 48;
        if (!secp256k1_decode_check_point(&C_G[i], sp) ||
            !secp256k1_bls_point_parse(&C_B[i], ep)) {
            return 0;
        }
        secp256k1_sha256_write(hash_ctx, &hash_state, sp, 33);
        secp256k1_sha256_write(hash_ctx, &hash_state, ep, 48);

        /* sumG += C_G[i] * 2^i */
        /* sumB += C_B[i] * 2^i */
        if (i == 0) {
            secp256k1_ge_set_gej(&ge, &C_G[i]);
            eQ = C_B[i];
        } else {
            secp256k1_scalar_clear(&scs);
            secp256k1_scalar_cadd_bit(&scs, i, 1);
            secp256k1_ecmult(&sQ, &C_G[i], &scs, &secp256k1_scalar_zero);
            secp256k1_ge_set_gej(&ge, &sQ);

            bls_scalar_pow2(&sce, i);
            secp256k1_bls_point_mul(&eQ, &C_B[i], &sce);
        }

        secp256k1_gej_add_ge(&sumG, &sumG, &ge);

        secp256k1_bls_point_add(&sumB, &sumB, &eQ);
    }

    if (!secp256k1_gej_serialize(ctx, tmp_bytes, &sumG) ||
        0 != sodium_memcmp(proof, tmp_bytes, 33)) {
        return 0;
    }

    secp256k1_bls_point_serialize(tmp_bytes, &sumB);
    if (0 != sodium_memcmp(proof + 33, tmp_bytes, 48)) {
        return 0;
    }

    secp256k1_sha256_finalize(hash_ctx, &hash_state, preimage_hash);

    secp256k1_sha256_initialize(&hash_J);
    secp256k1_sha256_initialize(&hash_K);

    pJ_hash = proof + ofs + 81 * n_bits;
    pK_hash = proof + ofs + 81 * n_bits + 32;

    p_proof_a0 = proof + ofs + 81 * n_bits + 64;
    p_proof_a1 = p_proof_a0 + 32 * n_bits;
    p_proof_b0 = p_proof_a1 + 32 * n_bits;
    p_proof_b1 = p_proof_b0 + 32 * n_bits;

    for (i = 0; i < n_bits; ++i) {
        secp256k1_scalar ej, sc_a;
        secp256k1_bls_scalar ek, sc_b;
        unsigned char bJ[33];
        unsigned char bK[48];
        dleag_bls_hash(tmp_bytes, hash_ctx, preimage_hash, pJ_hash, 32, pK_hash, 32, i, 0);
        if (!hash_sc_secp256k1(&ej, hash_ctx, tmp_bytes) ||
            !hash_sc_bls(&ek, hash_ctx, tmp_bytes)) {
            return 0;
        }
        for (j = 0; j < 2; ++j) {
            secp256k1_scalar_set_b32(&sc_a, (j == 0 ? p_proof_a0 : p_proof_a1) + 32 * i, &overflow);
            if (overflow || secp256k1_scalar_is_zero(&sc_a)) {
                return 0;
            }

            if (!bls_decode_check_scalar(&sc_b, (j == 0 ? p_proof_b0 : p_proof_b1) + 32 * i)) {
                return 0;
            }
            if (j == 0) {
                /* J = HG * a[i * 2 + j] - C_G[i] * ej */
                secp256k1_ecmult(&spj1, &gej_gen_s_b, &sc_a, &secp256k1_scalar_zero);
                secp256k1_ecmult(&spj2, &C_G[i], &ej, &secp256k1_scalar_zero);
                secp256k1_ge_set_gej(&s_pt, &spj2);
                secp256k1_ge_neg_inplace(&s_pt);
                secp256k1_gej_add_ge(&spj2, &spj1, &s_pt);
                if (!secp256k1_gej_serialize(ctx, bJ, &spj2)) {
                    return 0;
                }

                /* K = HB * b[i * 2 + j] - C_B[i] * ek */
                secp256k1_bls_point_mul(&ep1, &gej_gen_e_b, &sc_b);
                secp256k1_bls_point_mul(&ep2, &C_B[i], &ek);
                secp256k1_bls_point_sub(&ep2, &ep1, &ep2);
                secp256k1_bls_point_serialize(bK, &ep2);

                /* Get new scalars for next iteration, j == 1 */
                dleag_bls_hash(tmp_bytes, hash_ctx, preimage_hash, bJ, 33, bK, 48, i, j + 1);
                if (!hash_sc_secp256k1(&ej, hash_ctx, tmp_bytes) ||
                    !hash_sc_bls(&ek, hash_ctx, tmp_bytes)) {
                    return 0;
                }
            } else {
                /* J = HG * a[i * 2 + j] - (C_G[i] - G) * ej */
                secp256k1_ecmult(&spj1, &gej_gen_s_b, &sc_a, &secp256k1_scalar_zero);
                secp256k1_ge_set_gej(&s_pt, &gej_gen_s_a);
                secp256k1_ge_neg_inplace(&s_pt);
                secp256k1_gej_add_ge(&spj2, &C_G[i], &s_pt);
                secp256k1_ecmult(&spj2, &spj2, &ej, &secp256k1_scalar_zero);
                secp256k1_ge_set_gej(&s_pt, &spj2);
                secp256k1_ge_neg_inplace(&s_pt);
                secp256k1_gej_add_ge_var(&spj2, &spj1, &s_pt, NULL); /* s_pt is infinity when C_G[i] == G */
                if (!secp256k1_gej_serialize(ctx, bJ, &spj2)) {
                    return 0;
                }

                /* K = HB * b[i * 2 + j]) - (C_B[i] - B) * ek */
                secp256k1_bls_point_mul(&ep1, &gej_gen_e_b, &sc_b);
                secp256k1_bls_point_sub(&ep2, &C_B[i], &gej_gen_e_a);
                secp256k1_bls_point_mul(&ep2, &ep2, &ek);
                secp256k1_bls_point_sub(&ep2, &ep1, &ep2);
                secp256k1_bls_point_serialize(bK, &ep2);
            }
        }
        secp256k1_sha256_write(hash_ctx, &hash_J, bJ, 33);
        secp256k1_sha256_write(hash_ctx, &hash_K, bK, 48);
    }
    secp256k1_sha256_finalize(hash_ctx, &hash_J, J_hash);
    secp256k1_sha256_finalize(hash_ctx, &hash_K, K_hash);

    if (0 != sodium_memcmp(J_hash, pJ_hash, 32)) {
        return 0;
    }
    if (0 != sodium_memcmp(K_hash, pK_hash, 32)) {
        return 0;
    }

    return 1;
}

int secp256k1_bls_dleag_verify_bls_point(const secp256k1_context *ctx, const unsigned char *p) {
    secp256k1_bls_point P;
    VERIFY_CHECK(ctx != NULL);
    (void)ctx;
    return secp256k1_bls_point_parse(&P, p);
}

int secp256k1_bls_dleag_prove(
    const secp256k1_context *ctx,
    unsigned char *proof_out,
    size_t *proof_len,
    const unsigned char *key,
    size_t n_bits,
    const unsigned char *nonce,
    const unsigned char *msg32) {
    return secp256k1_dleag_bls_prove(ctx, proof_out, proof_len, key, n_bits, nonce,
                                     &secp256k1_generator_const_g, &secp256k1_generator_const_h,
                                     secp256k1_bls_gen_a, secp256k1_bls_gen_b, msg32);
}

int secp256k1_bls_dleag_verify(
    const secp256k1_context *ctx,
    const unsigned char *proof,
    size_t proof_len,
    const unsigned char *msg32) {
    return secp256k1_dleag_bls_verify(ctx, proof, proof_len, 252,
                                      &secp256k1_generator_const_g, &secp256k1_generator_const_h,
                                      secp256k1_bls_gen_a, secp256k1_bls_gen_b, msg32);
}

#endif
