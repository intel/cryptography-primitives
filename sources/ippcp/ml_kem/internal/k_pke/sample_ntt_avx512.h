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
 * SampleNTT rejection step (FIPS 203 Alg 7, lines 5-12) for AVX-512.
 *
 * cp_rejUniform_avx512(out, ctr, buf, len) reads len bytes (len % 24 == 0) of the SHAKE128
 * stream, turns each 3 bytes into two 12-bit candidates d1, d2, keeps the ones < q in order
 * and appends them to out[ctr..255]. Returns the new ctr (<= 256). Same values and order as
 * the scalar loop in cp_SampleNTT (matrix_a_gen.c).
 *
 * The input is public (A is derived from rho), so the kernel may branch on it.
 * Never reads past buf + len and never writes past out + 256.
 *
 * K1 (VBMI + VBMI2): vpermb spreads 48 bytes into 32 words, vpcompressw packs the accepted.
 * K0 (AVX512BW): vpermd + vpshufb spread 48 bytes, vpcompressd packs 16 words at a time
 * (zero-extended to dwords, packed, truncated back).
 */
#ifndef SAMPLE_NTT_AVX512_H
#define SAMPLE_NTT_AVX512_H

#include <immintrin.h>

/* Words 2i, 2i+1 of 32 come from bytes 3i, 3i+1 and 3i+1, 3i+2. Even words keep the low 12
 * bits, odd words are shifted right by 4. */
static __inline __m512i cp_rej_decode48(__m512i bytes)
{
#if (_IPP32E >= _IPP32E_K1)
    /* clang-format off */
    const __m512i idx = _mm512_set_epi8(47, 46, 46, 45, 44, 43, 43, 42, 41, 40, 40, 39, 38, 37, 37, 36,
                                        35, 34, 34, 33, 32, 31, 31, 30, 29, 28, 28, 27, 26, 25, 25, 24,
                                        23, 22, 22, 21, 20, 19, 19, 18, 17, 16, 16, 15, 14, 13, 13, 12,
                                        11, 10, 10, 9, 8, 7, 7, 6, 5, 4, 4, 3, 2, 1, 1, 0);
    /* clang-format on */
    __m512i w = _mm512_permutexvar_epi8(idx, bytes);
#else
    /* 128-bit lane i gets bytes 12i..12i+11 (dwords 3i..3i+2), then the same spread in-lane */
    const __m512i didx = _mm512_set_epi32(0, 11, 10, 9, 0, 8, 7, 6, 0, 5, 4, 3, 0, 2, 1, 0);
    const __m512i bidx =
        _mm512_broadcast_i32x4(_mm_set_epi8(11, 10, 10, 9, 8, 7, 7, 6, 5, 4, 4, 3, 2, 1, 1, 0));
    __m512i w = _mm512_shuffle_epi8(_mm512_permutexvar_epi32(didx, bytes), bidx);
#endif
    const __m512i shift = _mm512_set1_epi32(0x00040000); /* 0 for even words, 4 for odd */
    w                   = _mm512_srlv_epi16(w, shift);
    return _mm512_and_si512(w, _mm512_set1_epi16(0x0FFF));
}

/* Append the words of v selected by m (in order) to out[ctr..], at most 256 - ctr of them. */
static __inline int cp_rej_store(Ipp16s* out, int ctr, __m512i v, __mmask32 m)
{
    int n = _mm_popcnt_u32((unsigned)m);
#if (_IPP32E >= _IPP32E_K1)
    __m512i c = _mm512_maskz_compress_epi16(m, v);
    if (ctr + 32 <= 256)
        _mm512_storeu_si512((void*)(out + ctr), c);
    else
        _mm512_mask_storeu_epi16(out + ctr, (__mmask32)((1ull << (256 - ctr)) - 1), c);
#else
    __mmask16 mlo = (__mmask16)m, mhi = (__mmask16)(m >> 16);
    int nlo    = _mm_popcnt_u32(mlo);
    __m256i lo = _mm512_cvtepi32_epi16(
        _mm512_maskz_compress_epi32(mlo, _mm512_cvtepu16_epi32(_mm512_castsi512_si256(v))));
    __m256i hi = _mm512_cvtepi32_epi16(
        _mm512_maskz_compress_epi32(mhi, _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64(v, 1))));
    if (ctr + 32 <= 256) {
        _mm256_storeu_si256((__m256i*)(out + ctr), lo);
        _mm256_storeu_si256((__m256i*)(out + ctr + nlo), hi);
    } else {
        int room = 256 - ctr;
        _mm256_mask_storeu_epi16(out + ctr, (__mmask16)((1u << (room < 16 ? room : 16)) - 1), lo);
        room -= nlo;
        if (room > 0)
            _mm256_mask_storeu_epi16(out + ctr + nlo,
                                     (__mmask16)((1u << (room < 16 ? room : 16)) - 1),
                                     hi);
    }
#endif
    ctr += n;
    return ctr < 256 ? ctr : 256;
}

static __inline int cp_rejUniform_avx512(Ipp16s* out, int ctr, const Ipp8u* buf, int len)
{
    const __m512i q = _mm512_set1_epi16(CP_ML_KEM_Q);
    int pos         = 0;
    for (; pos + 48 <= len && ctr < 256; pos += 48) {
        __m512i v = cp_rej_decode48(_mm512_maskz_loadu_epi8(0x0000FFFFFFFFFFFFull, buf + pos));
        ctr       = cp_rej_store(out, ctr, v, _mm512_cmplt_epu16_mask(v, q));
    }
    if (pos < len && ctr < 256) { /* 24 bytes left: 16 candidates */
        __m512i v = cp_rej_decode48(_mm512_maskz_loadu_epi8(0x0000000000FFFFFFull, buf + pos));
        ctr       = cp_rej_store(out, ctr, v, _mm512_cmplt_epu16_mask(v, q) & 0xFFFF);
    }
    return ctr;
}

#endif
