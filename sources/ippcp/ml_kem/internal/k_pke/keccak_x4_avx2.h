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

/* 4-way Keccak-f[1600] in ymm, two rounds per loop pass. Same permutation as keccakf_x4 in
 * hash/sha3/pcpsha3_avx2_mb4.c (static there). */
#ifndef KECCAK_X4_AVX2_H
#define KECCAK_X4_AVX2_H
#include <immintrin.h>
#define ROL(x, r) _mm256_or_si256(_mm256_slli_epi64((x), (r)), _mm256_srli_epi64((x), 64 - (r)))
/* chi term: ~b & c */
#define ANDN(b, c) _mm256_andnot_si256((b), (c))
#define XOR(a, b)  _mm256_xor_si256((a), (b))
/* a ^ (~b & c): one chi output word. */
#define CHI(a, b, c) XOR((a), ANDN((b), (c)))
/* Parity of one state column (5 words). */
#define XOR5(a, b, c, d, e) XOR(XOR(XOR((a), (b)), XOR((c), (d))), (e))

/* Rotate left by 8 and by 56 as one in-lane byte shuffle. vpshufb issues on the shuffle
   port, so these two rho offsets stop competing with vpsllq/vpsrlq. Output byte j of a
   64-bit lane takes source byte (j - 1) mod 8 for ROL_8 and (j + 1) mod 8 for ROL_56, plus
   the lane's byte offset. */
#define ROL_8(x)                                                            \
    _mm256_shuffle_epi8((x),                                                \
                        _mm256_set_epi64x((long long)0x1e1d1c1b1a19181fULL, \
                                          (long long)0x1615141312111017ULL, \
                                          (long long)0x0e0d0c0b0a09080fULL, \
                                          (long long)0x0605040302010007ULL))
#define ROL_56(x)                                                           \
    _mm256_shuffle_epi8((x),                                                \
                        _mm256_set_epi64x((long long)0x181f1e1d1c1b1a19ULL, \
                                          (long long)0x1017161514131211ULL, \
                                          (long long)0x080f0e0d0c0b0a09ULL, \
                                          (long long)0x0007060504030201ULL))
/* Rho rotation by a compile-time offset, picking the cheapest form for each offset. */
#define ROL_RHO(x, r) ((r) == 0 ? (x) : (r) == 8 ? ROL_8(x) : (r) == 56 ? ROL_56(x) : ROL((x), (r)))

/* Keccak-f[1600] iota round constants, one per round (FIPS 202 Algorithm 6). */
__ALIGN32 static const Ipp64u KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* Theta, first half: the 5 column parities, then the 5 correction words applied below.
   thetaD[x] = parity[x-1] ^ ROL(parity[x+1], 1), indices mod 5. */
#define THETA_PREPARE()                                           \
    columnParity0 = XOR5(word00, word10, word20, word30, word40); \
    columnParity1 = XOR5(word01, word11, word21, word31, word41); \
    columnParity2 = XOR5(word02, word12, word22, word32, word42); \
    columnParity3 = XOR5(word03, word13, word23, word33, word43); \
    columnParity4 = XOR5(word04, word14, word24, word34, word44); \
    thetaD0       = XOR(columnParity4, ROL(columnParity1, 1));    \
    thetaD1       = XOR(columnParity0, ROL(columnParity2, 1));    \
    thetaD2       = XOR(columnParity1, ROL(columnParity3, 1));    \
    thetaD3       = XOR(columnParity2, ROL(columnParity4, 1));    \
    thetaD4       = XOR(columnParity3, ROL(columnParity0, 1))

/* clang-format off */
/* The row macros below are kept hand-aligned: clang-format would put each of ROW_STEP's
   15 arguments on its own line, hiding the rho-offset / chi-rotation table that makes
   them checkable against FIPS 202. */

/* One output row: finish theta on the 5 source words, rho-rotate them, and write them
   into a ROTATED subset of the fixed chi-input set chiIn0..chiIn4 - that rotation IS pi,
   so no data is moved to permute lanes. Chi then always reads chiIn0..chiIn4 in natural
   order and its 5 results overwrite the 5 source words in place.
   Source words and chi inputs never alias: the chi inputs were filled by the PREVIOUS
   row's rho step, so reading them here is reading the previous row's output. */
#define ROW_STEP(src0, src1, src2, src3, src4,       \
                 rho0, rho1, rho2, rho3, rho4,       \
                 dst0, dst1, dst2, dst3, dst4)       \
    (dst0) = ROL_RHO(XOR((src0), thetaD0), (rho0)); \
    (dst1) = ROL_RHO(XOR((src1), thetaD1), (rho1)); \
    (dst2) = ROL_RHO(XOR((src2), thetaD2), (rho2)); \
    (dst3) = ROL_RHO(XOR((src3), thetaD3), (rho3)); \
    (dst4) = ROL_RHO(XOR((src4), thetaD4), (rho4)); \
    (src0) = CHI(chiIn0, chiIn1, chiIn2);           \
    (src1) = CHI(chiIn1, chiIn2, chiIn3);           \
    (src2) = CHI(chiIn2, chiIn3, chiIn4);           \
    (src3) = CHI(chiIn3, chiIn4, chiIn0);           \
    (src4) = CHI(chiIn4, chiIn0, chiIn1)

/* The 5 rows of a round differ only in their rho offsets and in how far the chi-input set
   is rotated (pi). Both are fixed per row position, so bind them once here; only the
   state words vary from round to round. */
#define ROW_STEP_0(src0, src1, src2, src3, src4)     \
    ROW_STEP(src0, src1, src2, src3, src4,           \
              0,  44,  43,  21,  14,                 \
             chiIn0, chiIn1, chiIn2, chiIn3, chiIn4)
#define ROW_STEP_1(src0, src1, src2, src3, src4)     \
    ROW_STEP(src0, src1, src2, src3, src4,           \
              3,  45,  61,  28,  20,                 \
             chiIn2, chiIn3, chiIn4, chiIn0, chiIn1)
#define ROW_STEP_2(src0, src1, src2, src3, src4)     \
    ROW_STEP(src0, src1, src2, src3, src4,           \
             18,   1,   6,  25,   8,                 \
             chiIn4, chiIn0, chiIn1, chiIn2, chiIn3)
#define ROW_STEP_3(src0, src1, src2, src3, src4)     \
    ROW_STEP(src0, src1, src2, src3, src4,           \
             36,  10,  15,  56,  27,                 \
             chiIn1, chiIn2, chiIn3, chiIn4, chiIn0)
#define ROW_STEP_4(src0, src1, src2, src3, src4)     \
    ROW_STEP(src0, src1, src2, src3, src4,           \
             41,   2,  62,  55,  39,                 \
             chiIn3, chiIn4, chiIn0, chiIn1, chiIn2)
/* clang-format on */

/* Iota: add the round constant to the (0,0) word. */
#define IOTA(word, roundConst) (word) = XOR((word), _mm256_set1_epi64x((long long)(roundConst)))

/* Two rounds. Pi is expressed as register naming, so after two rounds the state sits in
   permuted names; the block at the end moves it back to the names round 1 reads (plain
   register renames for the compiler), so the macro can be repeated 12 times. */
/* clang-format off */
#define TWO_ROUNDS(firstRound)                                          \
    THETA_PREPARE();                                                    \
    ROW_STEP_0(word00, word11, word22, word33, word44);                 \
    IOTA(word00, KECCAK_RC[(firstRound) + 0]);                          \
    ROW_STEP_1(word20, word31, word42, word03, word14);                 \
    ROW_STEP_2(word40, word01, word12, word23, word34);                 \
    ROW_STEP_3(word10, word21, word32, word43, word04);                 \
    ROW_STEP_4(word30, word41, word02, word13, word24);                 \
                                                                        \
    THETA_PREPARE();                                                    \
    ROW_STEP_0(word00, word31, word12, word43, word24);                 \
    IOTA(word00, KECCAK_RC[(firstRound) + 1]);                          \
    ROW_STEP_1(word40, word21, word02, word33, word14);                 \
    ROW_STEP_2(word30, word11, word42, word23, word04);                 \
    ROW_STEP_3(word20, word01, word32, word13, word44);                 \
    ROW_STEP_4(word10, word41, word22, word03, word34);                 \
    {                                                                   \
        __m256i t11 = word21, t22 = word42, t33 = word13, t44 = word34; \
        __m256i t20 = word30, t31 = word01, t42 = word22, t03 = word43; \
        __m256i t40 = word10, t01 = word31, t12 = word02, t34 = word44; \
        __m256i t10 = word40, t21 = word11, t43 = word03, t04 = word24; \
        __m256i t30 = word20, t02 = word12, t13 = word33, t24 = word04; \
        word11 = t11; word22 = t22; word33 = t33; word44 = t44;         \
        word20 = t20; word31 = t31; word42 = t42; word03 = t03;         \
        word40 = t40; word01 = t01; word12 = t12; word34 = t34;         \
        word10 = t10; word21 = t21; word43 = t43; word04 = t04;         \
        word30 = t30; word02 = t02; word13 = t13; word24 = t24;         \
    }
/* clang-format on */

/* 4-way Keccak-f[1600] permutation. One state word = 4 independent 64-bit lanes.
   word<y><x> is state[5*y + x]. */
static void keccakf_x4(__m256i state[25])
{
    __m256i word00 = state[0], word01 = state[1], word02 = state[2], word03 = state[3],
            word04 = state[4];
    __m256i word10 = state[5], word11 = state[6], word12 = state[7], word13 = state[8],
            word14 = state[9];
    __m256i word20 = state[10], word21 = state[11], word22 = state[12], word23 = state[13],
            word24 = state[14];
    __m256i word30 = state[15], word31 = state[16], word32 = state[17], word33 = state[18],
            word34 = state[19];
    __m256i word40 = state[20], word41 = state[21], word42 = state[22], word43 = state[23],
            word44 = state[24];
    __m256i columnParity0, columnParity1, columnParity2, columnParity3, columnParity4;
    __m256i thetaD0, thetaD1, thetaD2, thetaD3, thetaD4;
    __m256i chiIn0, chiIn1, chiIn2, chiIn3, chiIn4;

    /* 24 rounds as 12 x TWO_ROUNDS */
    for (int r = 0; r < 24; r += 2) {
        TWO_ROUNDS(r);
    }

    state[0]  = word00;
    state[1]  = word01;
    state[2]  = word02;
    state[3]  = word03;
    state[4]  = word04;
    state[5]  = word10;
    state[6]  = word11;
    state[7]  = word12;
    state[8]  = word13;
    state[9]  = word14;
    state[10] = word20;
    state[11] = word21;
    state[12] = word22;
    state[13] = word23;
    state[14] = word24;
    state[15] = word30;
    state[16] = word31;
    state[17] = word32;
    state[18] = word33;
    state[19] = word34;
    state[20] = word40;
    state[21] = word41;
    state[22] = word42;
    state[23] = word43;
    state[24] = word44;
}

#undef ROL
#undef ANDN
#undef XOR
#undef CHI
#undef XOR5
#undef ROL_8
#undef ROL_56
#undef ROL_RHO
#undef THETA_PREPARE
#undef ROW_STEP
#undef ROW_STEP_0
#undef ROW_STEP_1
#undef ROW_STEP_2
#undef ROW_STEP_3
#undef ROW_STEP_4
#undef IOTA
#undef TWO_ROUNDS
#endif
