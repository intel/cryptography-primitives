/*************************************************************************
* Copyright (C) 2026 Intel Corporation
*
* Licensed under the Apache License,  Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* 	http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law  or agreed  to  in  writing,  software
* distributed under  the License  is  distributed  on  an  "AS IS"  BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the  specific  language  governing  permissions  and
* limitations under the License.
*************************************************************************/

/*
 * AVX2 ByteEncode_d / ByteDecode_d, Compress_d / Decompress_d and SamplePolyCBD_eta, the
 * ymm form of the K0 path in pack_avx512.h (same bits as the scalar code in kernels.c, same
 * d / eta). A ymm is K0 lanes 0-1, and lanes 2-3 repeat that pattern (8d bits are whole
 * bytes), so the first half of each K0 table row is used. No data-dependent branches or
 * addresses. Reads and writes stay inside the buffers: the last window of encode / decode
 * goes through a stack block (AVX2 has no byte masks).
 */
#ifndef PACK_AVX2_H
#define PACK_AVX2_H

#include <immintrin.h>
#include "ml_kem/internal/k_pke/pack_avx512_tables.h"

/* row of d in the pack tables, -1 if d has no AVX2 path */
static __inline int cp_pack256_row(int d)
{
    for (int r = 0; r < 6; r++)
        if (cp_pack512_d[r] == d)
            return r;
    return -1;
}

static __inline __m256i cp_canon256(__m256i c) /* c in (-q, q) -> [0, q) */
{
    return _mm256_add_epi16(
        c,
        _mm256_and_si256(_mm256_srai_epi16(c, 15), _mm256_set1_epi16(CP_ML_KEM_Q)));
}

/* dwords 0..7 (lo), 8..15 (hi), all < 2^16 -> 16 words in order */
static __inline __m256i cp_pack32to16(__m256i lo, __m256i hi)
{
    return _mm256_permute4x64_epi64(_mm256_packus_epi32(lo, hi), 0xD8);
}

/* ---------------- ByteDecode_d: 8 coefficients (dwords) from a d-byte window -------------- */
static __inline __m256i cp_dec256_8(const Ipp8u* w, int d, int r)
{
    __m256i src =
        _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)w)),
                                _mm_loadu_si128((const __m128i*)(w + cp_dec512_k0_base[r][1])),
                                1);
    __m256i g = _mm256_shuffle_epi8(src, _mm256_load_si256((const __m256i*)cp_dec512_k0_idx[r]));
    g         = _mm256_srlv_epi32(g, _mm256_load_si256((const __m256i*)cp_dec512_shift[r]));
    return _mm256_and_si256(g, _mm256_set1_epi32((1 << d) - 1));
}

/* p[0..255] <- ByteDecode_d(B), B has 32d bytes. A window reads up to d/2 + 16 bytes. */
static __inline void cp_byteDecode256(Ipp16s* p, int d, const Ipp8u* B, int r)
{
    const Ipp8u* end = B + 32 * d;
    __ALIGN32 Ipp8u last[64];
    for (int i = 0; i < 256; i += 16, B += 2 * d) {
        const Ipp8u* w = B;
        if (B + 2 * d + 16 > end) { /* last windows (public position) */
            PadBlock(0, last, sizeof(last));
            CopyBlock(B, last, (cpSize)(end - B));
            w = last;
        }
        __m256i lo = cp_dec256_8(w, d, r);
        __m256i hi = cp_dec256_8(w + d, d, r);
        _mm256_storeu_si256((__m256i*)(p + i), cp_pack32to16(lo, hi));
    }
    PurgeBlock(last, sizeof(last));
}

/* ---------------- ByteEncode_d: B[0..32d) <- low d bits of p[0..255] ---------------------- */
static __inline void cp_byteEncode256(Ipp8u* B, int d, const Ipp16s* p, int r)
{
    const __m256i mask = _mm256_set1_epi16((Ipp16s)((1 << d) - 1));
    const __m256i mul  = _mm256_set1_epi32(1 | (1 << (16 + d)));
    const __m256i lo32 = _mm256_set1_epi64x(0xFFFFFFFFll);
    const __m256i lo40 = _mm256_set1_epi64x(0xFFFFFFFFFFll);
    const __m256i idx  = _mm256_load_si256((const __m256i*)cp_enc512_k0_idx[r]);
    Ipp8u* end         = B + 32 * d;
    __ALIGN32 Ipp8u last[32];
    for (int i = 0; i < 256; i += 16, B += 2 * d) {
        __m256i v = _mm256_and_si256(_mm256_loadu_si256((const __m256i*)(p + i)), mask);
        __m256i x = _mm256_madd_epi16(v, mul);
        x         = _mm256_or_si256(_mm256_and_si256(x, lo32),
                            _mm256_slli_epi64(_mm256_srli_epi64(x, 32), (int)(2 * d)));
        if (d == 11) {
            __m256i t = _mm256_bslli_epi128(_mm256_srli_epi64(x, 40), 8);
            x         = _mm256_blend_epi32(_mm256_and_si256(x, lo40),
                                   _mm256_or_si256(_mm256_slli_epi64(x, 4), t),
                                   0xCC);
        } else if (d & 1) {
            x = _mm256_or_si256(x, _mm256_slli_epi64(_mm256_bsrli_epi128(x, 8), (int)(4 * d)));
        }
        x = _mm256_shuffle_epi8(x, idx); /* lane l: d bytes at 0 */
        if (B + d + 16 <= end) {         /* overlapping 16-byte stores, later ones fix the tail */
            _mm_storeu_si128((__m128i*)B, _mm256_castsi256_si128(x));
            _mm_storeu_si128((__m128i*)(B + d), _mm256_extracti128_si256(x, 1));
        } else {
            _mm_storeu_si128((__m128i*)last, _mm256_castsi256_si128(x));
            _mm_storeu_si128((__m128i*)(last + d), _mm256_extracti128_si256(x, 1));
            CopyBlock(last, B, (cpSize)(2 * d));
        }
    }
    PurgeBlock(last, sizeof(last));
}

/* ---------------- Compress_d / Decompress_d, in place (formulas: pack_avx512.h) ----------- */
static __inline __m256i cp_div2q256(__m256i n)
{
    const __m256i m = _mm256_set1_epi64x(165141429);
    __m256i even    = _mm256_srli_epi64(_mm256_mul_epu32(n, m), 40);
    __m256i odd     = _mm256_srli_epi64(_mm256_mul_epu32(_mm256_srli_epi64(n, 32), m), 40);
    return _mm256_or_si256(even, _mm256_slli_epi64(odd, 32));
}
static __inline void cp_compress256(Ipp16s* p, int d)
{
    const __m256i q    = _mm256_set1_epi32(CP_ML_KEM_Q);
    const __m256i mask = _mm256_set1_epi32((1 << d) - 1);
    for (int i = 0; i < 256; i += 16) {
        __m256i u  = cp_canon256(_mm256_loadu_si256((const __m256i*)(p + i)));
        __m256i lo = _mm256_cvtepu16_epi32(_mm256_castsi256_si128(u));
        __m256i hi = _mm256_cvtepu16_epi32(_mm256_extracti128_si256(u, 1));
        lo = _mm256_and_si256(cp_div2q256(_mm256_add_epi32(_mm256_slli_epi32(lo, d + 1), q)), mask);
        hi = _mm256_and_si256(cp_div2q256(_mm256_add_epi32(_mm256_slli_epi32(hi, d + 1), q)), mask);
        _mm256_storeu_si256((__m256i*)(p + i), cp_pack32to16(lo, hi));
    }
}
static __inline void cp_decompress256(Ipp16s* p, int d)
{
    const __m256i q = _mm256_set1_epi16(CP_ML_KEM_Q);
    for (int i = 0; i < 256; i += 16) {
        __m256i u = _mm256_slli_epi16(_mm256_loadu_si256((const __m256i*)(p + i)), 15 - d);
        _mm256_storeu_si256((__m256i*)(p + i), _mm256_mulhrs_epi16(u, q));
    }
}

/* ---------------- SamplePolyCBD_eta, output in [0, q) (bit layout: pack_avx512.h) --------- */
static __inline void cp_cbd256(Ipp16s* p, const Ipp8u* seed, int eta)
{
    if (eta == 2) {
        const __m256i m4 = _mm256_set1_epi16(0xF), m5 = _mm256_set1_epi16(5),
                      m3 = _mm256_set1_epi16(3);
        for (int i = 0; i < 256; i += 16, seed += 8) {
            __m256i x = _mm256_cvtepu8_epi32(_mm_loadl_epi64((const __m128i*)seed));
            x = _mm256_and_si256(_mm256_or_si256(x, _mm256_slli_epi32(_mm256_srli_epi32(x, 4), 16)),
                                 m4);
            __m256i t = _mm256_add_epi16(_mm256_and_si256(x, m5),
                                         _mm256_and_si256(_mm256_srli_epi16(x, 1), m5));
            __m256i c = _mm256_sub_epi16(_mm256_and_si256(t, m3), _mm256_srli_epi16(t, 2));
            _mm256_storeu_si256((__m256i*)(p + i), cp_canon256(c));
        }
    } else {
        /* 24 bytes -> 32 coefficients: lane 0 gets bytes 0..11, lane 1 bytes 12..23 (at 4) */
        /* clang-format off */
        const __m256i idx  = _mm256_setr_epi8(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1,
                                              4, 5, 6, -1, 7, 8, 9, -1, 10, 11, 12, -1, 13, 14, 15, -1);
        /* clang-format on */
        const __m256i m249 = _mm256_set1_epi32(0x249249), m7 = _mm256_set1_epi8(7);
        for (int i = 0; i < 256; i += 32, seed += 24) {
            __m256i src = _mm256_inserti128_si256(
                _mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)seed)),
                _mm_loadl_epi64((const __m128i*)(seed + 16)),
                1);
            __m256i g =
                _mm256_shuffle_epi8(_mm256_permute4x64_epi64(src, 0x94), idx); /* q0 q1 q1 q2 */
            __m256i s =
                _mm256_add_epi32(_mm256_and_si256(g, m249),
                                 _mm256_add_epi32(_mm256_and_si256(_mm256_srli_epi32(g, 1), m249),
                                                  _mm256_and_si256(_mm256_srli_epi32(g, 2), m249)));
            __m256i b = _mm256_or_si256(
                _mm256_or_si256(
                    _mm256_and_si256(s, _mm256_set1_epi32(0x3F)),
                    _mm256_and_si256(_mm256_slli_epi32(s, 2), _mm256_set1_epi32(0x3F00))),
                _mm256_or_si256(
                    _mm256_and_si256(_mm256_slli_epi32(s, 4), _mm256_set1_epi32(0x3F0000)),
                    _mm256_and_si256(_mm256_slli_epi32(s, 6), _mm256_set1_epi32(0x3F000000))));
            __m256i c = _mm256_sub_epi8(_mm256_and_si256(b, m7),
                                        _mm256_and_si256(_mm256_srli_epi16(b, 3), m7));
            _mm256_storeu_si256((__m256i*)(p + i),
                                cp_canon256(_mm256_cvtepi8_epi16(_mm256_castsi256_si128(c))));
            _mm256_storeu_si256((__m256i*)(p + i + 16),
                                cp_canon256(_mm256_cvtepi8_epi16(_mm256_extracti128_si256(c, 1))));
        }
    }
}

#endif
