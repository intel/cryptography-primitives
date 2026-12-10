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
 * ML-KEM AVX2 NTT, inverse NTT and multiplyNTT, bit-exact with the scalar ntt.c (same
 * operations per coefficient as ntt_avx512.h, 16 at a time).
 *
 * Layer len 128 runs over memory (pairs f[16i], f[16i + 128]). Each half (128 coefficients)
 * is then loaded into 8 ymm for len 64, 32, 16; for len 8, 4, 2 a pair of ymm (32
 * coefficients) is split into A / B (tables: ntt_avx2_tables.h) and put back after the
 * butterflies.
 * The inverse runs the same steps backwards; its len 128 pass also does the final * 1441.
 */
#ifndef NTT_AVX2_H
#define NTT_AVX2_H

#include "stateless_pqc/ml_kem_internal/ml_kem_avx2.h"
#include "ml_kem/internal/k_pke/ntt_avx2_tables.h"

#define CP_NTT256_CT(a, b, z, zq)                \
    {                                            \
        __m256i t_ = cp_mont256((b), (z), (zq)); \
        (b)        = _mm256_sub_epi16((a), t_);  \
        (a)        = _mm256_add_epi16((a), t_);  \
    }

/* bound: |a|, |b| <= q, so |a + b| <= 2q (ntt_avx512.h) */
#define CP_INTT256_GS(a, b, z, zq)                                     \
    {                                                                  \
        __m256i t_ = (a);                                              \
        (a)        = cp_barrett256(_mm256_add_epi16(t_, (b)));         \
        (b)        = cp_mont256(_mm256_sub_epi16((b), t_), (z), (zq)); \
    }

static __inline __m256i cp_z256(int i) { return _mm256_set1_epi16(cp_mlkem_zetas_ntt[i]); }
static __inline __m256i cp_zq256(int i)
{
    return _mm256_set1_epi16((Ipp16s)(cp_mlkem_zetas_ntt[i] * CP_ML_KEM_QINV16));
}

/* (x, y) -> A, B for layer l (0: len 8, 1: len 4, 2: len 2) and back */
static __inline void cp_ntt256_split(int l, __m256i x, __m256i y, __m256i* a, __m256i* b)
{
    if (l == 0) {
        *a = _mm256_permute2x128_si256(x, y, 0x20);
        *b = _mm256_permute2x128_si256(x, y, 0x31);
    } else if (l == 1) {
        *a = _mm256_unpacklo_epi64(x, y);
        *b = _mm256_unpackhi_epi64(x, y);
    } else {
        *a = _mm256_blend_epi32(x, _mm256_slli_epi64(y, 32), 0xAA);
        *b = _mm256_blend_epi32(_mm256_srli_epi64(x, 32), y, 0xAA);
    }
}
static __inline void cp_ntt256_merge(int l, __m256i a, __m256i b, __m256i* x, __m256i* y)
{
    if (l == 0) {
        *x = _mm256_permute2x128_si256(a, b, 0x20);
        *y = _mm256_permute2x128_si256(a, b, 0x31);
    } else if (l == 1) {
        *x = _mm256_unpacklo_epi64(a, b);
        *y = _mm256_unpackhi_epi64(a, b);
    } else {
        *x = _mm256_blend_epi32(a, _mm256_slli_epi64(b, 32), 0xAA);
        *y = _mm256_blend_epi32(_mm256_srli_epi64(a, 32), b, 0xAA);
    }
}

static __inline void cp_NTT256(Ipp16s* f)
{
    /* len 128 */
    __m256i z = cp_z256(1), zq = cp_zq256(1);
    for (int i = 0; i < 128; i += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i*)(f + i));
        __m256i b = _mm256_loadu_si256((const __m256i*)(f + i + 128));
        CP_NTT256_CT(a, b, z, zq);
        _mm256_storeu_si256((__m256i*)(f + i), a);
        _mm256_storeu_si256((__m256i*)(f + i + 128), b);
    }
    for (int h = 0; h < 2; h++) {
        Ipp16s* g = f + 128 * h;
        __m256i r[8];
        for (int i = 0; i < 8; i++)
            r[i] = _mm256_loadu_si256((const __m256i*)(g + 16 * i));
        /* len 64, 32, 16: zeta index 128 / len + group */
        z  = cp_z256(2 + h);
        zq = cp_zq256(2 + h);
        for (int i = 0; i < 4; i++)
            CP_NTT256_CT(r[i], r[i + 4], z, zq);
        for (int blk = 0; blk < 2; blk++) {
            z  = cp_z256(4 + 2 * h + blk);
            zq = cp_zq256(4 + 2 * h + blk);
            for (int i = 0; i < 2; i++)
                CP_NTT256_CT(r[4 * blk + i], r[4 * blk + i + 2], z, zq);
        }
        for (int blk = 0; blk < 4; blk++) {
            z  = cp_z256(8 + 4 * h + blk);
            zq = cp_zq256(8 + 4 * h + blk);
            CP_NTT256_CT(r[2 * blk], r[2 * blk + 1], z, zq);
        }
        /* len 8, 4, 2 inside each pair */
        for (int p = 0; p < 4; p++) {
            int blk   = 4 * h + p;
            __m256i x = r[2 * p], y = r[2 * p + 1], a, b;
            for (int l = 0; l < 3; l++) {
                cp_ntt256_split(l, x, y, &a, &b);
                CP_NTT256_CT(a,
                             b,
                             _mm256_load_si256((const __m256i*)cp_ntt256_zeta[l][blk]),
                             _mm256_load_si256((const __m256i*)cp_ntt256_zqinv[l][blk]));
                cp_ntt256_merge(l, a, b, &x, &y);
            }
            _mm256_storeu_si256((__m256i*)(g + 32 * p), x);
            _mm256_storeu_si256((__m256i*)(g + 32 * p + 16), y);
        }
    }
}

static __inline void cp_inverseNTT256(Ipp16s* f)
{
    __m256i z, zq;
    for (int h = 0; h < 2; h++) {
        Ipp16s* g = f + 128 * h;
        __m256i r[8];
        /* len 2, 4, 8 inside each pair */
        for (int p = 0; p < 4; p++) {
            int blk   = 4 * h + p;
            __m256i x = _mm256_loadu_si256((const __m256i*)(g + 32 * p));
            __m256i y = _mm256_loadu_si256((const __m256i*)(g + 32 * p + 16)), a, b;
            for (int l = 2; l >= 0; l--) {
                cp_ntt256_split(l, x, y, &a, &b);
                CP_INTT256_GS(a,
                              b,
                              _mm256_load_si256((const __m256i*)cp_intt256_zeta[l][blk]),
                              _mm256_load_si256((const __m256i*)cp_intt256_zqinv[l][blk]));
                cp_ntt256_merge(l, a, b, &x, &y);
            }
            r[2 * p]     = x;
            r[2 * p + 1] = y;
        }
        /* len 16, 32, 64: zeta index 256 / len - 1 - group */
        for (int blk = 0; blk < 4; blk++) {
            z  = cp_z256(15 - 4 * h - blk);
            zq = cp_zq256(15 - 4 * h - blk);
            CP_INTT256_GS(r[2 * blk], r[2 * blk + 1], z, zq);
        }
        for (int blk = 0; blk < 2; blk++) {
            z  = cp_z256(7 - 2 * h - blk);
            zq = cp_zq256(7 - 2 * h - blk);
            for (int i = 0; i < 2; i++)
                CP_INTT256_GS(r[4 * blk + i], r[4 * blk + i + 2], z, zq);
        }
        z  = cp_z256(3 - h);
        zq = cp_zq256(3 - h);
        for (int i = 0; i < 4; i++)
            CP_INTT256_GS(r[i], r[i + 4], z, zq);
        for (int i = 0; i < 8; i++)
            _mm256_storeu_si256((__m256i*)(g + 16 * i), r[i]);
    }
    /* len 128, then * 1441 = R^2 * 128^-1 mod q (cp_inverseNTT) */
    z               = cp_z256(1);
    zq              = cp_zq256(1);
    const __m256i c = _mm256_set1_epi16(1441), cq = _mm256_set1_epi16(CP_ML_KEM_INTT_F_QINV16);
    for (int i = 0; i < 128; i += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i*)(f + i));
        __m256i b = _mm256_loadu_si256((const __m256i*)(f + i + 128));
        CP_INTT256_GS(a, b, z, zq);
        _mm256_storeu_si256((__m256i*)(f + i), cp_mont256(a, c, cq));
        _mm256_storeu_si256((__m256i*)(f + i + 128), cp_mont256(b, c, cq));
    }
}

static __inline __m256i cp_swap16x2(__m256i v) /* swap the two words of every dword */
{
    /* clang-format off */
    return _mm256_shuffle_epi8(v, _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                                                   2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13));
    /* clang-format on */
}
/* cp_multiplyNTT, as cp_multiplyNTT512: even words a0/b0, odd a1/b1 */
static __inline void cp_multiplyNTT256(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    const __m256i qinv = _mm256_set1_epi16(CP_ML_KEM_QINV16);
    for (int i = 0; i < 256; i += 16) {
        __m256i a   = _mm256_loadu_si256((const __m256i*)(f + i));
        __m256i b   = _mm256_loadu_si256((const __m256i*)(g + i));
        __m256i bq  = _mm256_mullo_epi16(b, qinv);
        __m256i x   = cp_mont256(a, b, bq);                           /* a0 b0, a1 b1 */
        __m256i y   = cp_mont256(a, cp_swap16x2(b), cp_swap16x2(bq)); /* a0 b1, a1 b0 */
        __m256i gam = _mm256_slli_epi32(_mm256_cvtepu16_epi32(_mm_loadu_si128(
                                            (const __m128i*)(cp_mlkem_zetas_multiply_ntt + i / 2))),
                                        16);
        __m256i gx = cp_mont256(x, gam, _mm256_mullo_epi16(gam, qinv)); /* odd: Mont(gamma a1 b1) */
        __m256i c0 = _mm256_add_epi16(cp_swap16x2(gx), x);
        __m256i c1 = _mm256_add_epi16(y, cp_swap16x2(y));
        _mm256_storeu_si256((__m256i*)(h + i), _mm256_blend_epi16(c0, c1, 0xAA));
    }
}

/* int32 Montgomery reduction and the accumulated basemul: as cp_mont32_512 /
 * cp_basemulAcc512 (ntt_avx512.h), 8 pairs per ymm */
static __inline __m256i cp_mont32_256(__m256i x)
{
    __m256i m = _mm256_mullo_epi16(x, _mm256_set1_epi16(CP_ML_KEM_QINV16));
    __m256i h = _mm256_mulhi_epi16(m, _mm256_set1_epi16(CP_ML_KEM_Q));
    return _mm256_sub_epi32(_mm256_srai_epi32(x, 16),
                            _mm256_srai_epi32(_mm256_slli_epi32(h, 16), 16));
}
static __inline void cp_basemulAcc256(Ipp16s* out, const Ipp16s* a, const Ipp16s* b, int k)
{
    const __m256i qinv = _mm256_set1_epi16(CP_ML_KEM_QINV16);
    for (int i = 0; i < 256; i += 16) {
        __m256i gamma =
            _mm256_slli_epi32(_mm256_cvtepu16_epi32(_mm_loadu_si128(
                                  (const __m128i*)(cp_mlkem_zetas_multiply_ntt + i / 2))),
                              16);
        __m256i gammaQinv = _mm256_mullo_epi16(gamma, qinv);
        __m256i sumC0 = _mm256_setzero_si256(), sumC1 = _mm256_setzero_si256();
        for (int j = 0; j < k; j++) {
            __m256i aj = _mm256_loadu_si256((const __m256i*)(a + 256 * j + i));
            __m256i bj = _mm256_loadu_si256((const __m256i*)(b + 256 * j + i));
            __m256i bg = cp_mont256(bj, gamma, gammaQinv);
            sumC0 =
                _mm256_add_epi32(sumC0, _mm256_madd_epi16(aj, _mm256_blend_epi16(bj, bg, 0xAA)));
            sumC1 = _mm256_add_epi32(sumC1, _mm256_madd_epi16(aj, cp_swap16x2(bj)));
        }
        __m256i c0 = cp_mont32_256(sumC0), c1 = cp_mont32_256(sumC1);
        _mm256_storeu_si256((__m256i*)(out + i),
                            _mm256_blend_epi16(c0, _mm256_slli_epi32(c1, 16), 0xAA));
    }
}

#endif
