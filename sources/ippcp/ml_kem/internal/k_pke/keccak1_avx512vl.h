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
 * One-stream Keccak-f[1600] with AVX-512VL, one lane per xmm register. Used by the lane
 * scheduler for batches with one busy lane.
 * Needs KECCAK_RC (keccak_x8.h).
 */
#ifndef KECCAK1_AVX512VL_H
#define KECCAK1_AVX512VL_H

#include <immintrin.h>

IPPCP_FORCEINLINE void cp_keccak1_round(__m128i lane[25], const Ipp64u* pRoundConstant)
{
    __m128i perm[25], parity[5], parityRot[5];
    int i;

    /* theta: column parities; the D term is added inside rho-pi below */
    for (i = 0; i < 5; i++) {
        parity[i] = _mm_ternarylogic_epi64(lane[i], lane[i + 5], lane[i + 10], 0x96);
        parity[i] = _mm_ternarylogic_epi64(parity[i], lane[i + 15], lane[i + 20], 0x96);
    }
    for (i = 0; i < 5; i++)
        parityRot[i] = _mm_rol_epi64(parity[i], 1);

    /* theta + rho + pi: perm[y + 5 * ((2x + 3y) % 5)] = rol(lane[x + 5y] ^ D[x], r[x][y]) */
    perm[0]  = _mm_ternarylogic_epi64(lane[0], parity[4], parityRot[1], 0x96);
    perm[1]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[6], parity[0], parityRot[2], 0x96), 44);
    perm[2]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[12], parity[1], parityRot[3], 0x96), 43);
    perm[3]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[18], parity[2], parityRot[4], 0x96), 21);
    perm[4]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[24], parity[3], parityRot[0], 0x96), 14);
    perm[5]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[3], parity[2], parityRot[4], 0x96), 28);
    perm[6]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[9], parity[3], parityRot[0], 0x96), 20);
    perm[7]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[10], parity[4], parityRot[1], 0x96), 3);
    perm[8]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[16], parity[0], parityRot[2], 0x96), 45);
    perm[9]  = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[22], parity[1], parityRot[3], 0x96), 61);
    perm[10] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[1], parity[0], parityRot[2], 0x96), 1);
    perm[11] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[7], parity[1], parityRot[3], 0x96), 6);
    perm[12] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[13], parity[2], parityRot[4], 0x96), 25);
    perm[13] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[19], parity[3], parityRot[0], 0x96), 8);
    perm[14] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[20], parity[4], parityRot[1], 0x96), 18);
    perm[15] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[4], parity[3], parityRot[0], 0x96), 27);
    perm[16] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[5], parity[4], parityRot[1], 0x96), 36);
    perm[17] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[11], parity[0], parityRot[2], 0x96), 10);
    perm[18] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[17], parity[1], parityRot[3], 0x96), 15);
    perm[19] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[23], parity[2], parityRot[4], 0x96), 56);
    perm[20] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[2], parity[1], parityRot[3], 0x96), 62);
    perm[21] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[8], parity[2], parityRot[4], 0x96), 55);
    perm[22] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[14], parity[3], parityRot[0], 0x96), 39);
    perm[23] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[15], parity[4], parityRot[1], 0x96), 41);
    perm[24] = _mm_rol_epi64(_mm_ternarylogic_epi64(lane[21], parity[0], parityRot[2], 0x96), 2);

    /* chi: lane[x + 5y] = perm[x + 5y] ^ (~perm[x + 1 + 5y] & perm[x + 2 + 5y]) */
    for (i = 0; i < 25; i += 5) {
        lane[i + 0] = _mm_ternarylogic_epi64(perm[i + 0], perm[i + 1], perm[i + 2], 0xD2);
        lane[i + 1] = _mm_ternarylogic_epi64(perm[i + 1], perm[i + 2], perm[i + 3], 0xD2);
        lane[i + 2] = _mm_ternarylogic_epi64(perm[i + 2], perm[i + 3], perm[i + 4], 0xD2);
        lane[i + 3] = _mm_ternarylogic_epi64(perm[i + 3], perm[i + 4], perm[i + 0], 0xD2);
        lane[i + 4] = _mm_ternarylogic_epi64(perm[i + 4], perm[i + 0], perm[i + 1], 0xD2);
    }

    /* iota */
    lane[0] = _mm_xor_si128(lane[0], _mm_maskz_loadu_epi64(1, pRoundConstant));
}

/* state word w at state[w * stride]: stride 8 runs it in place on one lane of the x8 state */
static __inline void cp_keccak1_avx512vl(Ipp64u* state, int stride)
{
    __m128i lane[25];
    /* one-lane masked moves: plain 64-bit moves get merged into ymm + shuffles by icx */
    for (int i = 0; i < 25; i++)
        lane[i] = _mm_maskz_loadu_epi64(1, &state[i * stride]);
    for (int round = 0; round < 24; round += 2) {
        cp_keccak1_round(lane, &KECCAK_RC[round]);
        cp_keccak1_round(lane, &KECCAK_RC[round + 1]);
    }
    for (int i = 0; i < 25; i++)
        _mm_mask_storeu_epi64(&state[i * stride], 1, lane[i]);
}

#endif
