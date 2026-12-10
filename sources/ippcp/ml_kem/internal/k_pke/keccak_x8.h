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

/* 8-way Keccak-f[1600] in zmm: word w of lane l is qword l of a[w] (keccak_lanes.c) */
#ifndef KECCAK_X8_H
#define KECCAK_X8_H
#include <immintrin.h>
static const Ipp64u KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

#define XOR_512(a, b)         _mm512_xor_si512((a), (b))
#define ROL_512(a, r)         _mm512_rol_epi64((a), (r))
#define CHI_512(a, b, c)      _mm512_ternarylogic_epi64((a), (b), (c), 0xD2) /* a ^ (~b & c) */
#define XOR3_512(a, b, c)     _mm512_ternarylogic_epi64((a), (b), (c), 0x96) /* a ^ b ^ c    */
#define X5_512(a, b, c, d, e) XOR3_512(XOR3_512((a), (b), (c)), (d), (e))

/* One theta-rho-pi-chi column. The 5 D-corrected, rho-rotated inputs are written
   into a rotated subset of the fixed B set {B0..B4} (Bd1..Bd5) - that
   rotation IS the pi step. Chi always reads the fixed B set in natural order, so
   the pi-permuted lanes land in the right chi neighbours with no data movement. */
/* Theta folded into one 3-input XOR per lane, A ^ C[x-1] ^ rol(C[x+1],1), instead of
   building D[x] first and then A ^ D: fewer vector ops. Rc* = rol(C*, 1). */
#define TRPC(L1, L2, L3, L4, L5, Bd1, Bd2, Bd3, Bd4, Bd5, R1, R2, R3, R4, R5) \
    (Bd1) = ROL_512(XOR3_512(L1, C4, Rc1), R1);                               \
    (Bd2) = ROL_512(XOR3_512(L2, C0, Rc2), R2);                               \
    (Bd3) = ROL_512(XOR3_512(L3, C1, Rc3), R3);                               \
    (Bd4) = ROL_512(XOR3_512(L4, C2, Rc4), R4);                               \
    (Bd5) = ROL_512(XOR3_512(L5, C3, Rc0), R5);                               \
    (L1)  = CHI_512(B0, B1, B2);                                              \
    (L2)  = CHI_512(B1, B2, B3);                                              \
    (L3)  = CHI_512(B2, B3, B4);                                              \
    (L4)  = CHI_512(B3, B4, B0);                                              \
    (L5)  = CHI_512(B4, B0, B1)
#define THETA_C()                          \
    C0  = X5_512(s00, s05, s10, s15, s20); \
    C1  = X5_512(s01, s06, s11, s16, s21); \
    C2  = X5_512(s02, s07, s12, s17, s22); \
    C3  = X5_512(s03, s08, s13, s18, s23); \
    C4  = X5_512(s04, s09, s14, s19, s24); \
    Rc0 = ROL_512(C0, 1);                  \
    Rc1 = ROL_512(C1, 1);                  \
    Rc2 = ROL_512(C2, 1);                  \
    Rc3 = ROL_512(C3, 1);                  \
    Rc4 = ROL_512(C4, 1)

/* First column of a round also carries theta (column parities + D) and iota. */
#define TRPC0(L1, L2, L3, L4, L5, Bd1, Bd2, Bd3, Bd4, Bd5, R1, R2, R3, R4, R5, RC) \
    THETA_C();                                                                     \
    TRPC(L1, L2, L3, L4, L5, Bd1, Bd2, Bd3, Bd4, Bd5, R1, R2, R3, R4, R5);         \
    (L1) = XOR_512(L1, _mm512_set1_epi64((long long)(RC)))

/* Two rounds; sNN holds a[NN], state word x + 5y. Pi is expressed as register naming, so
   after two rounds the state sits in permuted names; the block at the end moves it back to
   the names round 1 reads (plain register renames for the compiler), so the macro can be
   repeated 12 times. */
/* clang-format off */
#define TWO_ROUNDS(i)                                                                       \
    TRPC0(s00, s06, s12, s18, s24, B0,B1,B2,B3,B4,  0, 44, 43, 21, 14, KECCAK_RC[(i) + 0]); \
    TRPC (s10, s16, s22, s03, s09, B2,B3,B4,B0,B1,  3, 45, 61, 28, 20);                     \
    TRPC (s20, s01, s07, s13, s19, B4,B0,B1,B2,B3, 18,  1,  6, 25,  8);                     \
    TRPC (s05, s11, s17, s23, s04, B1,B2,B3,B4,B0, 36, 10, 15, 56, 27);                     \
    TRPC (s15, s21, s02, s08, s14, B3,B4,B0,B1,B2, 41,  2, 62, 55, 39);                     \
    TRPC0(s00, s16, s07, s23, s14, B0,B1,B2,B3,B4,  0, 44, 43, 21, 14, KECCAK_RC[(i) + 1]); \
    TRPC (s20, s11, s02, s18, s09, B2,B3,B4,B0,B1,  3, 45, 61, 28, 20);                     \
    TRPC (s15, s06, s22, s13, s04, B4,B0,B1,B2,B3, 18,  1,  6, 25,  8);                     \
    TRPC (s10, s01, s17, s08, s24, B1,B2,B3,B4,B0, 36, 10, 15, 56, 27);                     \
    TRPC (s05, s21, s12, s03, s19, B3,B4,B0,B1,B2, 41,  2, 62, 55, 39);                     \
    {                                                                                       \
        __m512i t06 = s11, t12 = s22, t18 = s08, t24 = s19;                                 \
        __m512i t10 = s15, t16 = s01, t22 = s12, t03 = s23;                                 \
        __m512i t20 = s05, t01 = s16, t07 = s02, t19 = s24;                                 \
        __m512i t05 = s20, t11 = s06, t23 = s03, t04 = s14;                                 \
        __m512i t15 = s10, t02 = s07, t08 = s18, t14 = s04;                                 \
        s06 = t06; s12 = t12; s18 = t18; s24 = t24;                                         \
        s10 = t10; s16 = t16; s22 = t22; s03 = t03;                                         \
        s20 = t20; s01 = t01; s07 = t07; s19 = t19;                                         \
        s05 = t05; s11 = t11; s23 = t23; s04 = t04;                                         \
        s15 = t15; s02 = t02; s08 = t08; s14 = t14;                                         \
    }
/* clang-format on */

static __inline void keccakf_x8(__m512i a[25])
{
    __m512i s00 = a[0], s01 = a[1], s02 = a[2], s03 = a[3], s04 = a[4];
    __m512i s05 = a[5], s06 = a[6], s07 = a[7], s08 = a[8], s09 = a[9];
    __m512i s10 = a[10], s11 = a[11], s12 = a[12], s13 = a[13], s14 = a[14];
    __m512i s15 = a[15], s16 = a[16], s17 = a[17], s18 = a[18], s19 = a[19];
    __m512i s20 = a[20], s21 = a[21], s22 = a[22], s23 = a[23], s24 = a[24];
    __m512i C0, C1, C2, C3, C4, Rc0, Rc1, Rc2, Rc3, Rc4, B0, B1, B2, B3, B4;

    /* 24 rounds as 12 x TWO_ROUNDS */
    for (int r = 0; r < 24; r += 2) {
        TWO_ROUNDS(r);
    }

    a[0]  = s00;
    a[1]  = s01;
    a[2]  = s02;
    a[3]  = s03;
    a[4]  = s04;
    a[5]  = s05;
    a[6]  = s06;
    a[7]  = s07;
    a[8]  = s08;
    a[9]  = s09;
    a[10] = s10;
    a[11] = s11;
    a[12] = s12;
    a[13] = s13;
    a[14] = s14;
    a[15] = s15;
    a[16] = s16;
    a[17] = s17;
    a[18] = s18;
    a[19] = s19;
    a[20] = s20;
    a[21] = s21;
    a[22] = s22;
    a[23] = s23;
    a[24] = s24;
}

#undef XOR_512
#undef ROL_512
#undef CHI_512
#undef XOR3_512
#undef X5_512
#undef TRPC
#undef TRPC0
#undef THETA_C
#undef TWO_ROUNDS
static __inline void transpose8x8_qword(const __m512i in[8], __m512i out[8])
{
    __m512i t[8], u[8];
    /* stage 1: interleave qword pairs */
    t[0] = _mm512_unpacklo_epi64(in[0], in[1]);
    t[1] = _mm512_unpackhi_epi64(in[0], in[1]);
    t[2] = _mm512_unpacklo_epi64(in[2], in[3]);
    t[3] = _mm512_unpackhi_epi64(in[2], in[3]);
    t[4] = _mm512_unpacklo_epi64(in[4], in[5]);
    t[5] = _mm512_unpackhi_epi64(in[4], in[5]);
    t[6] = _mm512_unpacklo_epi64(in[6], in[7]);
    t[7] = _mm512_unpackhi_epi64(in[6], in[7]);
    /* stage 2: shuffle 128-bit lanes to gather groups of 4 */
    u[0] = _mm512_shuffle_i64x2(t[0], t[2], 0x88);
    u[1] = _mm512_shuffle_i64x2(t[1], t[3], 0x88);
    u[2] = _mm512_shuffle_i64x2(t[0], t[2], 0xDD);
    u[3] = _mm512_shuffle_i64x2(t[1], t[3], 0xDD);
    u[4] = _mm512_shuffle_i64x2(t[4], t[6], 0x88);
    u[5] = _mm512_shuffle_i64x2(t[5], t[7], 0x88);
    u[6] = _mm512_shuffle_i64x2(t[4], t[6], 0xDD);
    u[7] = _mm512_shuffle_i64x2(t[5], t[7], 0xDD);
    /* stage 3: final 256-bit halves -> row per lane */
    out[0] = _mm512_shuffle_i64x2(u[0], u[4], 0x88);
    out[1] = _mm512_shuffle_i64x2(u[1], u[5], 0x88);
    out[2] = _mm512_shuffle_i64x2(u[2], u[6], 0x88);
    out[3] = _mm512_shuffle_i64x2(u[3], u[7], 0x88);
    out[4] = _mm512_shuffle_i64x2(u[0], u[4], 0xDD);
    out[5] = _mm512_shuffle_i64x2(u[1], u[5], 0xDD);
    out[6] = _mm512_shuffle_i64x2(u[2], u[6], 0xDD);
    out[7] = _mm512_shuffle_i64x2(u[3], u[7], 0xDD);
}
#endif
