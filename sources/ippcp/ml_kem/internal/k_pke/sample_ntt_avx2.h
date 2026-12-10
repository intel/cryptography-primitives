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
 * SampleNTT rejection step for AVX2, same contract as cp_rejUniform_avx512
 * (sample_ntt_avx512.h): len % 24 == 0 bytes of the SHAKE128 stream, keeps the 12-bit
 * candidates < q in order, appends them to out[ctr..255], returns the new ctr.
 * 24 bytes -> 16 candidates per ymm; each 8-word half is packed with a shuffle from
 * cp_rej256_idx (public data: A comes from rho). Each half stores 16 bytes, so the vector
 * loop runs while ctr <= 240 and the scalar loop finishes. Reads stay inside buf + len.
 */
#ifndef SAMPLE_NTT_AVX2_H
#define SAMPLE_NTT_AVX2_H

#include <immintrin.h>
#include "ml_kem/internal/k_pke/rej_avx2_table.h"

/* word indices of the table row -> byte shuffle (2w, 2w + 1) */
static __inline __m128i cp_rej256_shuf(unsigned m)
{
    __m128i w = _mm_cvtepu8_epi16(_mm_loadl_epi64((const __m128i*)cp_rej256_idx[m]));
    return _mm_add_epi16(_mm_mullo_epi16(w, _mm_set1_epi16(0x0202)), _mm_set1_epi16(0x0100));
}

static __inline int cp_rejUniform_avx2(Ipp16s* out, int ctr, const Ipp8u* buf, int len)
{
    /* lane 0 gets bytes 0..11, lane 1 bytes 12..23 (at 4): words 2i, 2i+1 <- bytes 3i..3i+2 */
    /* clang-format off */
    const __m256i idx = _mm256_setr_epi8(0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11,
                                         4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15);
    /* clang-format on */
    const __m256i q   = _mm256_set1_epi16(CP_ML_KEM_Q);
    const __m256i m12 = _mm256_set1_epi16(0x0FFF);
    int pos           = 0;
    for (; pos + 24 <= len && ctr <= 240; pos += 24) {
        __m256i src = _mm256_inserti128_si256(
            _mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)(buf + pos))),
            _mm_loadl_epi64((const __m128i*)(buf + pos + 16)),
            1);
        __m256i w  = _mm256_shuffle_epi8(_mm256_permute4x64_epi64(src, 0x94), idx);
        w          = _mm256_blend_epi16(_mm256_and_si256(w, m12), _mm256_srli_epi16(w, 4), 0xAA);
        __m256i ok = _mm256_cmpgt_epi16(q, w);
        unsigned m = (unsigned)_mm256_movemask_epi8(_mm256_packs_epi16(ok, _mm256_setzero_si256()));
        unsigned m0 = m & 0xFF, m1 = (m >> 16) & 0xFF;
        _mm_storeu_si128((__m128i*)(out + ctr),
                         _mm_shuffle_epi8(_mm256_castsi256_si128(w), cp_rej256_shuf(m0)));
        ctr += _mm_popcnt_u32(m0);
        _mm_storeu_si128((__m128i*)(out + ctr),
                         _mm_shuffle_epi8(_mm256_extracti128_si256(w, 1), cp_rej256_shuf(m1)));
        ctr += _mm_popcnt_u32(m1);
    }
    return cp_rejUniformC(out, ctr, buf + pos, len - pos);
}

#endif
