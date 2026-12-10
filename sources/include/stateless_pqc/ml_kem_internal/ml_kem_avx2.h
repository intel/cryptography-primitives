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
 * ML-KEM AVX2 polynomial helpers (int16, 16 coefficients per ymm): the ymm forms of
 * ml_kem_avx512.h, same bits and same proofs. Callers keep the int16 sums exact.
 */
#ifndef ML_KEM_AVX2_H
#define ML_KEM_AVX2_H

#include <immintrin.h>

static __inline __m256i cp_mont256(__m256i a, __m256i b, __m256i bq)
{
    __m256i hi = _mm256_mulhi_epi16(a, b);
    __m256i m  = _mm256_mullo_epi16(a, bq);
    return _mm256_sub_epi16(hi, _mm256_mulhi_epi16(m, _mm256_set1_epi16(CP_ML_KEM_Q)));
}

static __inline __m256i cp_barrett256(__m256i x)
{
    const __m256i q = _mm256_set1_epi16(CP_ML_KEM_Q);
    __m256i t       = _mm256_srai_epi16(_mm256_mulhi_epi16(x, _mm256_set1_epi16(20159)), 10);
    __m256i r       = _mm256_sub_epi16(x, _mm256_mullo_epi16(t, q));
    r               = _mm256_sub_epi16(r, q);
    return _mm256_add_epi16(r, _mm256_and_si256(_mm256_srai_epi16(r, 15), q));
}

/* bounds of the add/sub callers: ml_kem.h notes */
static __inline void cp_polyAdd256(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    for (int i = 0; i < 256; i += 16)
        _mm256_storeu_si256(
            (__m256i*)(h + i),
            cp_barrett256(_mm256_add_epi16(_mm256_loadu_si256((const __m256i*)(f + i)),
                                           _mm256_loadu_si256((const __m256i*)(g + i)))));
}
static __inline void cp_polySub256(const Ipp16s* f, const Ipp16s* g, Ipp16s* h)
{
    for (int i = 0; i < 256; i += 16)
        _mm256_storeu_si256(
            (__m256i*)(h + i),
            cp_barrett256(_mm256_sub_epi16(_mm256_loadu_si256((const __m256i*)(f + i)),
                                           _mm256_loadu_si256((const __m256i*)(g + i)))));
}
static __inline void cp_polyBarrett256(Ipp16s* f)
{
    for (int i = 0; i < 256; i += 16)
        _mm256_storeu_si256((__m256i*)(f + i),
                            cp_barrett256(_mm256_loadu_si256((const __m256i*)(f + i))));
}
static __inline void cp_vecToMont256(Ipp16s* f)
{
    const __m256i c  = _mm256_set1_epi16(CP_ML_KEM_MONT_R2_MOD_Q);
    const __m256i cq = _mm256_set1_epi16(CP_ML_KEM_MONT_R2_QINV16);
    for (int i = 0; i < 256; i += 16)
        _mm256_storeu_si256((__m256i*)(f + i),
                            cp_mont256(_mm256_loadu_si256((const __m256i*)(f + i)), c, cq));
}

#endif
