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
 * ML-KEM AVX-512 polynomial helpers (int16, 32 coefficients per zmm, 8 zmm per poly).
 *
 * All helpers give the same bits as the scalar code in ml_kem.h / ntt.c:
 * - cp_mont512(a, b, bq) == cp_MontReduce((Ipp32s)a * b) lane by lane, for any int16 a, b,
 *   with bq = b * q^-1 mod 2^16. m = lo16(a * bq) = lo16(a * b * q^-1) is the scalar m, and
 *   hi16(a * b) - hi16(m * q) == (a * b - m * q) >> 16 exactly because both products have the
 *   same low 16 bits.
 * - int16 add/sub wrap like the scalar (Ipp16s) stores.
 * - cp_barrett512(x) == cp_mlkemBarrettReduce(x) for every int16 x (both return x mod q in
 *   [0, q)). Callers must pass the exact sum,
 *   i.e. the int16 add must not overflow; each call site states its bound.
 */
#ifndef ML_KEM_AVX512_H
#define ML_KEM_AVX512_H

#include <immintrin.h>

static __inline __m512i cp_mont512(__m512i a, __m512i b, __m512i bq)
{
    __m512i hi = _mm512_mulhi_epi16(a, b);
    __m512i m  = _mm512_mullo_epi16(a, bq);
    return _mm512_sub_epi16(hi, _mm512_mulhi_epi16(m, _mm512_set1_epi16(CP_ML_KEM_Q)));
}

/* x mod q in [0, q) for any int16 x: t = floor(x * 20159 / 2^26), r = x - t*q in [0, 2q),
 * then one conditional subtraction (r - q, add q back if negative). */
static __inline __m512i cp_barrett512(__m512i x)
{
    const __m512i q = _mm512_set1_epi16(CP_ML_KEM_Q);
    __m512i t       = _mm512_srai_epi16(_mm512_mulhi_epi16(x, _mm512_set1_epi16(20159)), 10);
    __m512i r       = _mm512_sub_epi16(x, _mm512_mullo_epi16(t, q));
    r               = _mm512_sub_epi16(r, q);
    return _mm512_add_epi16(r, _mm512_and_si512(_mm512_srai_epi16(r, 15), q));
}

/* h = f + g mod q. Bound: every caller adds values with |f + g| < 2^15 (ml_kem.h notes). */
static __inline void cp_polyAdd512(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    for (int i = 0; i < 256; i += 32)
        _mm512_storeu_si512(
            (void*)(h + i),
            cp_barrett512(_mm512_add_epi16(_mm512_loadu_si512((const void*)(f + i)),
                                           _mm512_loadu_si512((const void*)(g + i)))));
}
static __inline void cp_polySub512(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    for (int i = 0; i < 256; i += 32)
        _mm512_storeu_si512(
            (void*)(h + i),
            cp_barrett512(_mm512_sub_epi16(_mm512_loadu_si512((const void*)(f + i)),
                                           _mm512_loadu_si512((const void*)(g + i)))));
}
static __inline void cp_polyBarrett512(Ipp16s* f)
{
    for (int i = 0; i < 256; i += 32)
        _mm512_storeu_si512((void*)(f + i),
                            cp_barrett512(_mm512_loadu_si512((const void*)(f + i))));
}
/* a -> Mont(a * R^2 mod q) = a * R mod q, as cp_vecToMont */
static __inline void cp_vecToMont512(Ipp16s* f)
{
    const __m512i c  = _mm512_set1_epi16(CP_ML_KEM_MONT_R2_MOD_Q);
    const __m512i cq = _mm512_set1_epi16(CP_ML_KEM_MONT_R2_QINV16);
    for (int i = 0; i < 256; i += 32)
        _mm512_storeu_si512((void*)(f + i),
                            cp_mont512(_mm512_loadu_si512((const void*)(f + i)), c, cq));
}

#endif
