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
 * ML-KEM AVX-512 NTT, inverse NTT and multiplyNTT, bit-exact with the scalar ntt.c:
 * every coefficient goes through the same operations (cp_mont512 == cp_MontReduce, int16
 * wrap adds, cp_barrett512 == cp_mlkemBarrettReduce), only many at a time.
 *
 * Layout: r[0..7] hold c[32i .. 32i+31]. Layers len 128, 64, 32 pair whole registers. For
 * len 16, 8, 4, 2 the pair (r[2p], r[2p+1]) is split into A (coefficients with bit len
 * clear) and B = A + len with vpermt2d, butterflies run lane-wise, and the inverse
 * permutation puts the natural order back (tables: ntt_avx512_tables.h).
 */
#ifndef NTT_AVX512_H
#define NTT_AVX512_H

#include "stateless_pqc/ml_kem_internal/ml_kem_avx512.h"
#include "ml_kem/internal/k_pke/ntt_avx512_tables.h"

/* Cooley-Tukey: t = Mont(zeta * b); b = a - t; a = a + t (ntt.c cp_NTT) */
#define CP_NTT512_CT(a, b, z, zq)                \
    {                                            \
        __m512i t_ = cp_mont512((b), (z), (zq)); \
        (b)        = _mm512_sub_epi16((a), t_);  \
        (a)        = _mm512_add_epi16((a), t_);  \
    }

/* Gentleman-Sande: t = a; a = Barrett(t + b); b = Mont(zeta * (b - t)) (cp_inverseNTT).
 * Bound: inputs |a|, |b| <= q (invNTT input is a cp_basemulAcc output, |.| <= q - 1;
 * Barrett gives [0, q); Mont of |zeta * x| < 2^15 * q gives |.| <= q), so |a + b| <= 2q:
 * the int16 add is exact. */
#define CP_INTT512_GS(a, b, z, zq)                                     \
    {                                                                  \
        __m512i t_ = (a);                                              \
        (a)        = cp_barrett512(_mm512_add_epi16(t_, (b)));         \
        (b)        = cp_mont512(_mm512_sub_epi16((b), t_), (z), (zq)); \
    }

static __inline void cp_NTT512(Ipp16s* f)
{
    __m512i r[8];
    for (int i = 0; i < 8; i++)
        r[i] = _mm512_loadu_si512((const void*)(f + 32 * i));

    /* len 128 */
    __m512i z  = _mm512_set1_epi16(cp_ntt512_big_zeta[0]);
    __m512i zq = _mm512_set1_epi16(cp_ntt512_big_zqinv[0]);
    for (int i = 0; i < 4; i++)
        CP_NTT512_CT(r[i], r[i + 4], z, zq);
    /* len 64 */
    for (int blk = 0; blk < 2; blk++) {
        z  = _mm512_set1_epi16(cp_ntt512_big_zeta[1 + blk]);
        zq = _mm512_set1_epi16(cp_ntt512_big_zqinv[1 + blk]);
        for (int i = 0; i < 2; i++)
            CP_NTT512_CT(r[4 * blk + i], r[4 * blk + i + 2], z, zq);
    }
    /* len 32 */
    for (int blk = 0; blk < 4; blk++) {
        z  = _mm512_set1_epi16(cp_ntt512_big_zeta[3 + blk]);
        zq = _mm512_set1_epi16(cp_ntt512_big_zqinv[3 + blk]);
        CP_NTT512_CT(r[2 * blk], r[2 * blk + 1], z, zq);
    }
    /* len 16, 8, 4, 2 inside each pair of registers */
    for (int p = 0; p < 4; p++) {
        __m512i x = r[2 * p], y = r[2 * p + 1];
        for (int l = 0; l < 4; l++) {
            __m512i a = _mm512_permutex2var_epi32(x, _mm512_load_si512(cp_ntt512_permA[l]), y);
            __m512i b = _mm512_permutex2var_epi32(x, _mm512_load_si512(cp_ntt512_permB[l]), y);
            CP_NTT512_CT(a,
                         b,
                         _mm512_load_si512(cp_ntt512_zeta[l][p]),
                         _mm512_load_si512(cp_ntt512_zqinv[l][p]));
            x = _mm512_permutex2var_epi32(a, _mm512_load_si512(cp_ntt512_permX[l]), b);
            y = _mm512_permutex2var_epi32(a, _mm512_load_si512(cp_ntt512_permY[l]), b);
        }
        r[2 * p]     = x;
        r[2 * p + 1] = y;
    }
    for (int i = 0; i < 8; i++)
        _mm512_storeu_si512((void*)(f + 32 * i), r[i]);
}

static __inline void cp_inverseNTT512(Ipp16s* f)
{
    __m512i r[8];
    for (int i = 0; i < 8; i++)
        r[i] = _mm512_loadu_si512((const void*)(f + 32 * i));

    /* len 2, 4, 8, 16 inside each pair of registers */
    for (int p = 0; p < 4; p++) {
        __m512i x = r[2 * p], y = r[2 * p + 1];
        for (int l = 3; l >= 0; l--) {
            __m512i a = _mm512_permutex2var_epi32(x, _mm512_load_si512(cp_ntt512_permA[l]), y);
            __m512i b = _mm512_permutex2var_epi32(x, _mm512_load_si512(cp_ntt512_permB[l]), y);
            CP_INTT512_GS(a,
                          b,
                          _mm512_load_si512(cp_intt512_zeta[l][p]),
                          _mm512_load_si512(cp_intt512_zqinv[l][p]));
            x = _mm512_permutex2var_epi32(a, _mm512_load_si512(cp_ntt512_permX[l]), b);
            y = _mm512_permutex2var_epi32(a, _mm512_load_si512(cp_ntt512_permY[l]), b);
        }
        r[2 * p]     = x;
        r[2 * p + 1] = y;
    }
    /* len 32 */
    __m512i z, zq;
    for (int blk = 0; blk < 4; blk++) {
        z  = _mm512_set1_epi16(cp_intt512_big_zeta[3 + blk]);
        zq = _mm512_set1_epi16(cp_intt512_big_zqinv[3 + blk]);
        CP_INTT512_GS(r[2 * blk], r[2 * blk + 1], z, zq);
    }
    /* len 64 */
    for (int blk = 0; blk < 2; blk++) {
        z  = _mm512_set1_epi16(cp_intt512_big_zeta[1 + blk]);
        zq = _mm512_set1_epi16(cp_intt512_big_zqinv[1 + blk]);
        for (int i = 0; i < 2; i++)
            CP_INTT512_GS(r[4 * blk + i], r[4 * blk + i + 2], z, zq);
    }
    /* len 128 */
    z  = _mm512_set1_epi16(cp_intt512_big_zeta[0]);
    zq = _mm512_set1_epi16(cp_intt512_big_zqinv[0]);
    for (int i = 0; i < 4; i++)
        CP_INTT512_GS(r[i], r[i + 4], z, zq);
    /* times 1441 = R^2 * 128^-1 mod q, as cp_inverseNTT */
    z  = _mm512_set1_epi16(1441);
    zq = _mm512_set1_epi16(CP_ML_KEM_INTT_F_QINV16);
    for (int i = 0; i < 8; i++)
        _mm512_storeu_si512((void*)(f + 32 * i), cp_mont512(r[i], z, zq));
}

/* h = f * g in T_q (cp_multiplyNTT). Per pair (a0, a1), (b0, b1), gamma:
 *   c0 = Mont(gamma * Mont(a1 b1)) + Mont(a0 b0),  c1 = Mont(a0 b1) + Mont(a1 b0).
 * Even lanes hold a0/b0, odd lanes a1/b1; rol32 by 16 swaps the two words of each pair. */
static __inline void cp_multiplyNTT512(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    const __m512i qinv = _mm512_set1_epi16(CP_ML_KEM_QINV16);
    for (int i = 0; i < 256; i += 32) {
        __m512i a  = _mm512_loadu_si512((const void*)(f + i));
        __m512i b  = _mm512_loadu_si512((const void*)(g + i));
        __m512i bq = _mm512_mullo_epi16(b, qinv);
        __m512i x  = cp_mont512(a, b, bq); /* even: a0 b0, odd: a1 b1 */
        __m512i y =
            cp_mont512(a, _mm512_rol_epi32(b, 16), _mm512_rol_epi32(bq, 16)); /* a0 b1, a1 b0 */
        /* gamma of pair i/2 + k in the odd word of dword k */
        __m512i gam = _mm512_slli_epi32(_mm512_cvtepu16_epi32(_mm256_loadu_si256(
                                            (const __m256i*)(cp_mlkem_zetas_multiply_ntt + i / 2))),
                                        16);
        __m512i gx = cp_mont512(x, gam, _mm512_mullo_epi16(gam, qinv)); /* odd: Mont(gamma a1 b1) */
        __m512i c0 = _mm512_add_epi16(_mm512_rol_epi32(gx, 16), x);
        __m512i c1 = _mm512_add_epi16(y, _mm512_rol_epi32(y, 16));
        _mm512_storeu_si512((void*)(h + i), _mm512_mask_blend_epi16(0xAAAAAAAA, c0, c1));
    }
}

/* Montgomery reduction of int32 lanes: (x - m*q) / 2^16 with m = lo16(x) * q^-1, as
 * cp_mont512 (both products have the same low 16 bits). |x| < q * 2^15 gives |r| < q. */
static __inline __m512i cp_mont32_512(__m512i x)
{
    __m512i m = _mm512_mullo_epi16(x, _mm512_set1_epi16(CP_ML_KEM_QINV16)); /* even words */
    __m512i h = _mm512_mulhi_epi16(m, _mm512_set1_epi16(CP_ML_KEM_Q));
    return _mm512_sub_epi32(_mm512_srai_epi32(x, 16),
                            _mm512_srai_epi32(_mm512_slli_epi32(h, 16), 16));
}

/* out = sum_j a[j] * b[j] in T_q, see cp_basemulAcc (ml_kem.h) for the bounds. With
 * bg = Mont(gamma * b1): c0 = Mont(sum_j a0 b0 + a1 bg), c1 = Mont(sum_j a0 b1 + a1 b0);
 * vpmaddwd sums each pair's two products into an int32. */
static __inline void cp_basemulAcc512(Ipp16s* out, const Ipp16s* a, const Ipp16s* b, int k)
{
    const __m512i qinv = _mm512_set1_epi16(CP_ML_KEM_QINV16);
    for (int i = 0; i < 256; i += 32) {
        __m512i gamma =
            _mm512_slli_epi32(_mm512_cvtepu16_epi32(_mm256_loadu_si256(
                                  (const __m256i*)(cp_mlkem_zetas_multiply_ntt + i / 2))),
                              16);
        __m512i gammaQinv = _mm512_mullo_epi16(gamma, qinv);
        __m512i sumC0 = _mm512_setzero_si512(), sumC1 = _mm512_setzero_si512();
        for (int j = 0; j < k; j++) {
            __m512i aj = _mm512_loadu_si512((const void*)(a + 256 * j + i));
            __m512i bj = _mm512_loadu_si512((const void*)(b + 256 * j + i));
            __m512i bg = cp_mont512(bj, gamma, gammaQinv); /* odd: Mont(b1 gamma) */
            sumC0      = _mm512_add_epi32(
                sumC0,
                _mm512_madd_epi16(aj, _mm512_mask_blend_epi16(0xAAAAAAAA, bj, bg)));
            sumC1 =
                _mm512_add_epi32(sumC1,
                                 _mm512_madd_epi16(aj, _mm512_rol_epi32(bj, 16))); /* (b1, b0) */
        }
        __m512i c0 = cp_mont32_512(sumC0), c1 = cp_mont32_512(sumC1);
        _mm512_storeu_si512((void*)(out + i),
                            _mm512_mask_blend_epi16(0xAAAAAAAA, c0, _mm512_slli_epi32(c1, 16)));
    }
}

#endif
