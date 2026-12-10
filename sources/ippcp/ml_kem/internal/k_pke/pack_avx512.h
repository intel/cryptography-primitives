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
 * AVX-512 ByteEncode_d / ByteDecode_d, Compress_d / Decompress_d and SamplePolyCBD_eta for
 * ML-KEM, bit-exact with the scalar code in kernels.c for d in {1, 4, 5, 10, 11, 12} and
 * eta in {2, 3} (the values the parameter sets use; kernels.c rejects others). No branches
 * or memory accesses depend on the data: all run on secret inputs.
 * Reads and writes stay inside the buffers (masked loads/stores at the ends).
 * K1 uses vpermb (VBMI) for the byte moves; K0 does them per 128-bit lane with vpshufb.
 */
#ifndef PACK_AVX512_H
#define PACK_AVX512_H

#include <immintrin.h>
#include "ml_kem/internal/k_pke/pack_avx512_tables.h"

/* row of d in the pack tables, -1 if d has no AVX-512 path */
static __inline int cp_pack512_row(int d)
{
    for (int r = 0; r < 6; r++)
        if (cp_pack512_d[r] == d)
            return r;
    return -1;
}

static __inline __m512i cp_canon512(__m512i c) /* c in (-q, q) -> [0, q) */
{
    return _mm512_add_epi16(
        c,
        _mm512_and_si512(_mm512_srai_epi16(c, 15), _mm512_set1_epi16(CP_ML_KEM_Q)));
}

/* ---------------- ByteDecode_d: 16 coefficients (dwords) from a 2d-byte window ------------ */
static __inline __m512i cp_dec512_16(const Ipp8u* w, int d, int r)
{
    const int len = 2 * d;
#if (_IPP32E >= _IPP32E_K1)
    __m512i src = _mm512_maskz_loadu_epi8((__mmask64)((1ull << len) - 1), w);
    __m512i g   = _mm512_maskz_permutexvar_epi8((__mmask64)0x7777777777777777ull,
                                              _mm512_load_si512(cp_dec512_k1_idx[r]),
                                              src);
#else
    const int* base = cp_dec512_k0_base[r];
#define CP_DEC512_LANE(l)                                                                    \
    _mm_maskz_loadu_epi8((__mmask16)((1u << (len - base[l] < 16 ? len - base[l] : 16)) - 1), \
                         w + base[l])
    __m512i src     = _mm512_castsi128_si512(CP_DEC512_LANE(0));
    src             = _mm512_inserti32x4(src, CP_DEC512_LANE(1), 1);
    src             = _mm512_inserti32x4(src, CP_DEC512_LANE(2), 2);
    src             = _mm512_inserti32x4(src, CP_DEC512_LANE(3), 3);
#undef CP_DEC512_LANE
    __m512i g       = _mm512_shuffle_epi8(src, _mm512_load_si512(cp_dec512_k0_idx[r]));
#endif
    g = _mm512_srlv_epi32(g, _mm512_load_si512(cp_dec512_shift[r]));
    return _mm512_and_si512(g, _mm512_set1_epi32((1 << d) - 1));
}

/* p[0..255] <- ByteDecode_d(B), B has 32d bytes */
static __inline void cp_byteDecode512(Ipp16s* p, int d, const Ipp8u* B, int r)
{
    for (int i = 0; i < 256; i += 32, B += 4 * d) {
        __m256i lo = _mm512_cvtepi32_epi16(cp_dec512_16(B, d, r));
        __m256i hi = _mm512_cvtepi32_epi16(cp_dec512_16(B + 2 * d, d, r));
        _mm512_storeu_si512((void*)(p + i), _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1));
    }
}

/* ---------------- ByteEncode_d: B[0..32d) <- low d bits of p[0..255] ---------------------- */
static __inline void cp_byteEncode512(Ipp8u* B, int d, const Ipp16s* p, int r)
{
    const __m512i mask = _mm512_set1_epi16((Ipp16s)((1 << d) - 1));
    const __m512i mul  = _mm512_set1_epi32(1 | (1 << (16 + d))); /* words (1, 2^d) */
    const __m512i lo32 = _mm512_set1_epi64(0xFFFFFFFFll);
    const __m512i lo40 = _mm512_set1_epi64(0xFFFFFFFFFFll);
    for (int i = 0; i < 256; i += 32, B += 4 * d) {
        __m512i v = _mm512_and_si512(_mm512_loadu_si512((const void*)(p + i)), mask);
        __m512i x = _mm512_madd_epi16(v, mul); /* dword: c0 | c1 << d */
        /* qword j: coefficients 4j..4j+3, 4d bits */
        x = _mm512_or_si512(_mm512_and_si512(x, lo32),
                            _mm512_slli_epi64(_mm512_srli_epi64(x, 32), (unsigned)(2 * d)));
        if (d == 11) {
            /* qword pair -> 11 bytes: even keeps 40 bits, odd = odd << 4 | even >> 40 */
            __m512i t = _mm512_bslli_epi128(_mm512_srli_epi64(x, 40), 8);
            x         = _mm512_mask_blend_epi64(0xAA,
                                        _mm512_and_si512(x, lo40),
                                        _mm512_or_si512(_mm512_slli_epi64(x, 4), t));
        } else if (d & 1) {
            /* d = 1, 5: even qword = even | odd << 4d (8d bits = d bytes), odd qword unused */
            x = _mm512_or_si512(x, _mm512_slli_epi64(_mm512_bsrli_epi128(x, 8), (unsigned)(4 * d)));
        }
#if (_IPP32E >= _IPP32E_K1)
        x = _mm512_permutexvar_epi8(_mm512_load_si512(cp_enc512_k1_idx[r]), x);
        _mm512_mask_storeu_epi8(B, (__mmask64)((1ull << (4 * d)) - 1), x);
#else
        x            = _mm512_shuffle_epi8(x, _mm512_load_si512(cp_enc512_k0_idx[r]));
        const int* n = cp_enc512_k0_n[r];
        _mm_mask_storeu_epi8(B, (__mmask16)((1u << n[0]) - 1), _mm512_castsi512_si128(x));
        _mm_mask_storeu_epi8(B + n[0],
                             (__mmask16)((1u << n[1]) - 1),
                             _mm512_extracti32x4_epi32(x, 1));
        _mm_mask_storeu_epi8(B + n[0] + n[1],
                             (__mmask16)((1u << n[2]) - 1),
                             _mm512_extracti32x4_epi32(x, 2));
        _mm_mask_storeu_epi8(B + n[0] + n[1] + n[2],
                             (__mmask16)((1u << n[3]) - 1),
                             _mm512_extracti32x4_epi32(x, 3));
#endif
    }
}

/* ---------------- Compress_d / Decompress_d, in place ------------------------------------- */
/* round(u * 2^d / q) = floor((u * 2^(d+1) + q) / 2q) for u in [0, q). N < 2^24, and with
 * M = ceil(2^40 / 2q) = 165141429, floor(N / 2q) == (N * M) >> 40: M * 2q - 2^40 = 6506 and
 * 6506 * N < 2^40 for N < 2^24. */
static __inline __m512i cp_div2q512(__m512i n)
{
    const __m512i m = _mm512_set1_epi64(165141429);
    __m512i even    = _mm512_srli_epi64(_mm512_mul_epu32(n, m), 40);
    __m512i odd     = _mm512_srli_epi64(_mm512_mul_epu32(_mm512_srli_epi64(n, 32), m), 40);
    return _mm512_or_si512(even, _mm512_slli_epi64(odd, 32));
}
/* Input: Barrett-reduced coefficients (in (-q, q), as cp_Compress expects) */
static __inline void cp_compress512(Ipp16s* p, int d)
{
    const __m512i q    = _mm512_set1_epi32(CP_ML_KEM_Q);
    const __m512i mask = _mm512_set1_epi16((Ipp16s)((1 << d) - 1));
    for (int i = 0; i < 256; i += 32) {
        __m512i u  = cp_canon512(_mm512_loadu_si512((const void*)(p + i)));
        __m512i lo = _mm512_cvtepu16_epi32(_mm512_castsi512_si256(u));
        __m512i hi = _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64(u, 1));
        lo         = cp_div2q512(_mm512_add_epi32(_mm512_slli_epi32(lo, (unsigned)(d + 1)), q));
        hi         = cp_div2q512(_mm512_add_epi32(_mm512_slli_epi32(hi, (unsigned)(d + 1)), q));
        __m512i c  = _mm512_inserti64x4(_mm512_castsi256_si512(_mm512_cvtepi32_epi16(lo)),
                                       _mm512_cvtepi32_epi16(hi),
                                       1);
        _mm512_storeu_si512((void*)(p + i), _mm512_and_si512(c, mask));
    }
}
/* (u * q + 2^(d-1)) >> d == mulhrs(u * 2^(15-d), q) = (u * 2^(15-d) * q + 2^14) >> 15.
 * Input: ByteDecode_d output, u in [0, 2^d), so u * 2^(15-d) < 2^15. */
static __inline void cp_decompress512(Ipp16s* p, int d)
{
    const __m512i q = _mm512_set1_epi16(CP_ML_KEM_Q);
    /* count in an xmm: the int count of _mm512_slli_epi16 is int or unsigned by gcc version */
    const __m128i shift = _mm_cvtsi32_si128(15 - d);
    for (int i = 0; i < 256; i += 32) {
        __m512i u = _mm512_sll_epi16(_mm512_loadu_si512((const void*)(p + i)), shift);
        _mm512_storeu_si512((void*)(p + i), _mm512_mulhrs_epi16(u, q));
    }
}

/* ---------------- SamplePolyCBD_eta, output in [0, q) as the scalar (Barrett) ------------ */
static __inline void cp_cbd512(Ipp16s* p, const Ipp8u* seed, int eta)
{
    if (eta == 2) {
        /* coefficient i: bits 4i..4i+3 = x0 x1 y0 y1; byte k gives coefficients 2k (low nibble)
         * and 2k+1 (high nibble), which land in the low and high word of dword k */
        const __m512i m4 = _mm512_set1_epi16(0xF), m5 = _mm512_set1_epi16(5),
                      m3 = _mm512_set1_epi16(3);
        for (int i = 0; i < 256; i += 32, seed += 16) {
            __m512i x = _mm512_cvtepu8_epi32(_mm_loadu_si128((const __m128i*)seed));
            x = _mm512_and_si512(_mm512_or_si512(x, _mm512_slli_epi32(_mm512_srli_epi32(x, 4), 16)),
                                 m4);
            __m512i t = _mm512_add_epi16(_mm512_and_si512(x, m5),
                                         _mm512_and_si512(_mm512_srli_epi16(x, 1), m5));
            __m512i c = _mm512_sub_epi16(_mm512_and_si512(t, m3), _mm512_srli_epi16(t, 2));
            _mm512_storeu_si512((void*)(p + i), cp_canon512(c));
        }
    } else {
        /* eta = 3: 3 bytes -> 4 coefficients of 6 bits (x0 x1 x2 y0 y1 y2) */
        const __m512i m249 = _mm512_set1_epi32(0x249249), m7 = _mm512_set1_epi8(7);
        for (int i = 0; i < 256; i += 64, seed += 48) {
#if (_IPP32E >= _IPP32E_K1)
            __m512i g =
                _mm512_maskz_permutexvar_epi8((__mmask64)0x7777777777777777ull,
                                              _mm512_load_si512(cp_cbd3_k1_idx),
                                              _mm512_maskz_loadu_epi8(0x0000FFFFFFFFFFFFull, seed));
#else
            const __m512i didx = _mm512_set_epi32(0, 11, 10, 9, 0, 8, 7, 6, 0, 5, 4, 3, 0, 2, 1, 0);
            __m512i g          = _mm512_shuffle_epi8(
                _mm512_permutexvar_epi32(didx,
                                         _mm512_maskz_loadu_epi8(0x0000FFFFFFFFFFFFull, seed)),
                _mm512_load_si512(cp_cbd3_k0_idx));
#endif
            /* every 3-bit group <- the number of its set bits */
            __m512i s =
                _mm512_add_epi32(_mm512_and_si512(g, m249),
                                 _mm512_add_epi32(_mm512_and_si512(_mm512_srli_epi32(g, 1), m249),
                                                  _mm512_and_si512(_mm512_srli_epi32(g, 2), m249)));
            /* 6-bit group j -> byte j of the dword */
            __m512i b = _mm512_or_si512(
                _mm512_or_si512(
                    _mm512_and_si512(s, _mm512_set1_epi32(0x3F)),
                    _mm512_and_si512(_mm512_slli_epi32(s, 2), _mm512_set1_epi32(0x3F00))),
                _mm512_or_si512(
                    _mm512_and_si512(_mm512_slli_epi32(s, 4), _mm512_set1_epi32(0x3F0000)),
                    _mm512_and_si512(_mm512_slli_epi32(s, 6), _mm512_set1_epi32(0x3F000000))));
            __m512i c = _mm512_sub_epi8(_mm512_and_si512(b, m7),
                                        _mm512_and_si512(_mm512_srli_epi16(b, 3), m7));
            _mm512_storeu_si512((void*)(p + i),
                                cp_canon512(_mm512_cvtepi8_epi16(_mm512_castsi512_si256(c))));
            _mm512_storeu_si512((void*)(p + i + 32),
                                cp_canon512(_mm512_cvtepi8_epi16(_mm512_extracti64x4_epi64(c, 1))));
        }
    }
}

#endif
