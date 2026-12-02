/*************************************************************************
* Copyright (C) 2025 Intel Corporation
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

#ifndef _IPPCP_ML_DSA_H_
#define _IPPCP_ML_DSA_H_

#include "owndefs.h"
#include "pcptool.h"
#include "stateless_pqc/zetas.h"

typedef struct {
    Ipp8u* pStorageData;   // pointer to the actual memory (placed in the working buffers)
    Ipp32s bytesCapacity;  // bytesize of the storage for current operation
    Ipp32s bytesUsed;      // number of used bytes in the storage for current operation
    Ipp32s keyGenCapacity; // total bytesize of the storage for keyGen operation
    Ipp32s signCapacity;   // total bytesize of the storage for sign operation
    Ipp32s verifyCapacity; // total bytesize of the storage for verify operation
} _cpMLDSAStorage;

#define POLY_VALUE_T Ipp32s
#define STORAGE_T    _cpMLDSAStorage

#include "stateless_pqc/common.h"

typedef struct {
    Ipp32s gamma_1;
    Ipp32s gamma_2;
    Ipp8u tau;
    Ipp8u lambda_div_4;
    Ipp8u k;
    Ipp8u l;
    Ipp8u eta;
    Ipp8u beta;
    Ipp8u omega;
} _cpMLDSAParams;

struct _cpMLDSAState {
    _cpMLDSAParams params;   // ML DSA parameters
    Ipp32u idCtx;            // state's Id
    _cpMLDSAStorage storage; // management of the temporary data storage(variables, hash states)
};

/* State ID set\check helpers */
#define CP_ML_DSA_SET_ID(pCtx)   ((pCtx)->idCtx = (Ipp32u)idCtxMLDSA ^ (Ipp32u)IPP_UINT_PTR(pCtx))
#define CP_ML_DSA_VALID_ID(pCtx) ((((pCtx)->idCtx) ^ (Ipp32u)IPP_UINT_PTR(pCtx)) == idCtxMLDSA)

/* ML-DSA constants */
#define CP_ML_DSA_Q          (8380417)
#define CP_ML_DSA_D          (13)
#define CP_ML_DSA_N_BLOCKS   (32)
#define CP_ML_DSA_BITLEN_Q_D (10) // bitlen(CP_ML_DSA_Q - 1) - CP_ML_DSA_D
/* Bit lengths that depend on the parameter set: bitlen(2 * eta), bitlen(2 * gamma1 - 1)
   and bitlen((Q - 1) / (2 * gamma2) - 1). Written as their two possible values so the
   compiler keeps only those two cases of the pack/unpack switch. */
#define CP_ML_DSA_BITLEN_2ETA(eta)       ((eta) == 2 ? 3 : 4)
#define CP_ML_DSA_BITLEN_2GAMMA1(gamma1) ((gamma1) == (1 << 17) ? 18 : 20)
#define CP_ML_DSA_BITLEN_W1(gamma2)      ((gamma2) == (CP_ML_DSA_Q - 1) / 88 ? 6 : 4)

#define CP_ML_DSA_MAX_SIGN_ITERATIONS             (815)
#define CP_ML_DSA_MAX_REJ_BOUNDED_POLY_ITERATIONS (482)
#define CP_ML_DSA_MAX_REJ_NTT_POLY_ITERATIONS     (299)
#define CP_ML_DSA_MAX_SAMPLE_IN_BALL_ITERATIONS   (122)

//-------------------------------//
// Kernel functions declaration
//-------------------------------//

// =============================================
// 7.1 Conversion Between Data Types
// =============================================

// Algorithm 14 CoeffFromThreeBytes(𝑏0, 𝑏1, 𝑏2)
IPPCP_INLINE Ipp32s cp_ml_coeffFromThreeBytes(Ipp8u b0, Ipp8u b1, Ipp8u b2)
{
    if (b2 > 127) {
        b2 = (Ipp8u)(b2 - 128);
    }
    Ipp32s z = ((Ipp32s)(b0)) + (((Ipp32s)(b1)) << 8) + (((Ipp32s)(b2)) << 16);
    return (z < CP_ML_DSA_Q) ? z : -1;
}

// Algorithm 15 CoeffFromHalfByte(𝑏)
IPPCP_INLINE Ipp8s cp_ml_coeffFromHalfByte(Ipp8u b, Ipp8u eta)
{
    Ipp8s b_s = (Ipp8s)b;
    if (eta == 2 && b < 15) {
        // 2 - (b % 5);
        return (Ipp8s)(2 - (b_s - (b_s / 5) * 5));
    } else if (eta == 4 && b < 9) {
        return (Ipp8s)(4 - b_s);
    }
    return -100;
}

// Bit packing (Algorithms 16-19). Group-unrolled per-bitlen fast paths. Each groups a whole
// number of coefficients into a whole number of bytes with constant shifts; groups are
// independent, so the compiler can vectorize them.
//
// Two field transforms:
//   centered ("bitPack"):       field = base - coeff   (s1/s2, t0, z)
//   simple  ("simpleBitPack"):  field = coeff          (t1, w1)
//
// Only the bitlens the three parameter sets actually reach have a group function:
// centered 3, 4 (s1/s2), 13 (t0), 18, 20 (z); simple 4, 6 (w1), 10 (t1).

// bitlen 3: 8 coefficients in 3 bytes
IPPCP_INLINE void cp_ml_packGroup3(const Ipp32s* coeffsIn, Ipp32s base, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 8; group++) {
        Ipp8u* dstBytes      = packedOut + 3 * group;
        const Ipp32s* coeffs = coeffsIn + 8 * group;
        Ipp32u field0        = (Ipp32u)(base - coeffs[0]) & 0x7u;
        Ipp32u field1        = (Ipp32u)(base - coeffs[1]) & 0x7u;
        Ipp32u field2        = (Ipp32u)(base - coeffs[2]) & 0x7u;
        Ipp32u field3        = (Ipp32u)(base - coeffs[3]) & 0x7u;
        Ipp32u field4        = (Ipp32u)(base - coeffs[4]) & 0x7u;
        Ipp32u field5        = (Ipp32u)(base - coeffs[5]) & 0x7u;
        Ipp32u field6        = (Ipp32u)(base - coeffs[6]) & 0x7u;
        Ipp32u field7        = (Ipp32u)(base - coeffs[7]) & 0x7u;

        dstBytes[0] = (Ipp8u)(field0 | (field1 << 3) | (field2 << 6));
        dstBytes[1] = (Ipp8u)((field2 >> 2) | (field3 << 1) | (field4 << 4) | (field5 << 7));
        dstBytes[2] = (Ipp8u)((field5 >> 1) | (field6 << 2) | (field7 << 5));
    }
}
IPPCP_INLINE void cp_ml_unpackGroup3(const Ipp8u* packed, Ipp32s base, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 8; group++) {
        const Ipp8u* srcBytes = packed + 3 * group;
        Ipp32s* coeffs        = coeffsOut + 8 * group;

        coeffs[0] = base - (Ipp32s)((srcBytes[0]) & 0x7u);
        coeffs[1] = base - (Ipp32s)(((srcBytes[0] >> 3)) & 0x7u);
        coeffs[2] = base - (Ipp32s)(((srcBytes[0] >> 6) | ((Ipp32u)srcBytes[1] << 2)) & 0x7u);
        coeffs[3] = base - (Ipp32s)(((srcBytes[1] >> 1)) & 0x7u);
        coeffs[4] = base - (Ipp32s)(((srcBytes[1] >> 4)) & 0x7u);
        coeffs[5] = base - (Ipp32s)(((srcBytes[1] >> 7) | ((Ipp32u)srcBytes[2] << 1)) & 0x7u);
        coeffs[6] = base - (Ipp32s)(((srcBytes[2] >> 2)) & 0x7u);
        coeffs[7] = base - (Ipp32s)(((srcBytes[2] >> 5)) & 0x7u);
    }
}

// bitlen 4: 2 coefficients in 1 byte
IPPCP_INLINE void cp_ml_packGroup4(const Ipp32s* coeffsIn, Ipp32s base, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        Ipp8u* dstBytes      = packedOut + 1 * group;
        const Ipp32s* coeffs = coeffsIn + 2 * group;
        Ipp32u field0        = (Ipp32u)(base - coeffs[0]) & 0xFu;
        Ipp32u field1        = (Ipp32u)(base - coeffs[1]) & 0xFu;

        dstBytes[0] = (Ipp8u)(field0 | (field1 << 4));
    }
}
IPPCP_INLINE void cp_ml_unpackGroup4(const Ipp8u* packed, Ipp32s base, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        const Ipp8u* srcBytes = packed + 1 * group;
        Ipp32s* coeffs        = coeffsOut + 2 * group;

        coeffs[0] = base - (Ipp32s)((srcBytes[0]) & 0xFu);
        coeffs[1] = base - (Ipp32s)(((srcBytes[0] >> 4)) & 0xFu);
    }
}
IPPCP_INLINE void cp_ml_packSimpleGroup4(const Ipp32s* coeffsIn, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        Ipp8u* dstBytes      = packedOut + 1 * group;
        const Ipp32s* coeffs = coeffsIn + 2 * group;
        Ipp32u field0        = (Ipp32u)(coeffs[0]) & 0xFu;
        Ipp32u field1        = (Ipp32u)(coeffs[1]) & 0xFu;

        dstBytes[0] = (Ipp8u)(field0 | (field1 << 4));
    }
}
IPPCP_INLINE void cp_ml_unpackSimpleGroup4(const Ipp8u* packed, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        const Ipp8u* srcBytes = packed + 1 * group;
        Ipp32s* coeffs        = coeffsOut + 2 * group;

        coeffs[0] = (Ipp32s)((srcBytes[0]) & 0xFu);
        coeffs[1] = (Ipp32s)(((srcBytes[0] >> 4)) & 0xFu);
    }
}

// bitlen 6: 4 coefficients in 3 bytes
IPPCP_INLINE void cp_ml_packSimpleGroup6(const Ipp32s* coeffsIn, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        Ipp8u* dstBytes      = packedOut + 3 * group;
        const Ipp32s* coeffs = coeffsIn + 4 * group;
        Ipp32u field0        = (Ipp32u)(coeffs[0]) & 0x3Fu;
        Ipp32u field1        = (Ipp32u)(coeffs[1]) & 0x3Fu;
        Ipp32u field2        = (Ipp32u)(coeffs[2]) & 0x3Fu;
        Ipp32u field3        = (Ipp32u)(coeffs[3]) & 0x3Fu;

        dstBytes[0] = (Ipp8u)(field0 | (field1 << 6));
        dstBytes[1] = (Ipp8u)((field1 >> 2) | (field2 << 4));
        dstBytes[2] = (Ipp8u)((field2 >> 4) | (field3 << 2));
    }
}
IPPCP_INLINE void cp_ml_unpackSimpleGroup6(const Ipp8u* packed, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        const Ipp8u* srcBytes = packed + 3 * group;
        Ipp32s* coeffs        = coeffsOut + 4 * group;

        coeffs[0] = (Ipp32s)((srcBytes[0]) & 0x3Fu);
        coeffs[1] = (Ipp32s)(((srcBytes[0] >> 6) | ((Ipp32u)srcBytes[1] << 2)) & 0x3Fu);
        coeffs[2] = (Ipp32s)(((srcBytes[1] >> 4) | ((Ipp32u)srcBytes[2] << 4)) & 0x3Fu);
        coeffs[3] = (Ipp32s)(((srcBytes[2] >> 2)) & 0x3Fu);
    }
}

// bitlen 10: 4 coefficients in 5 bytes
IPPCP_INLINE void cp_ml_packSimpleGroup10(const Ipp32s* coeffsIn, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        Ipp8u* dstBytes      = packedOut + 5 * group;
        const Ipp32s* coeffs = coeffsIn + 4 * group;
        Ipp32u field0        = (Ipp32u)(coeffs[0]) & 0x3FFu;
        Ipp32u field1        = (Ipp32u)(coeffs[1]) & 0x3FFu;
        Ipp32u field2        = (Ipp32u)(coeffs[2]) & 0x3FFu;
        Ipp32u field3        = (Ipp32u)(coeffs[3]) & 0x3FFu;

        dstBytes[0] = (Ipp8u)(field0);
        dstBytes[1] = (Ipp8u)((field0 >> 8) | (field1 << 2));
        dstBytes[2] = (Ipp8u)((field1 >> 6) | (field2 << 4));
        dstBytes[3] = (Ipp8u)((field2 >> 4) | (field3 << 6));
        dstBytes[4] = (Ipp8u)((field3 >> 2));
    }
}
IPPCP_INLINE void cp_ml_unpackSimpleGroup10(const Ipp8u* packed, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        const Ipp8u* srcBytes = packed + 5 * group;
        Ipp32s* coeffs        = coeffsOut + 4 * group;

        coeffs[0] = (Ipp32s)((srcBytes[0] | ((Ipp32u)srcBytes[1] << 8)) & 0x3FFu);
        coeffs[1] = (Ipp32s)(((srcBytes[1] >> 2) | ((Ipp32u)srcBytes[2] << 6)) & 0x3FFu);
        coeffs[2] = (Ipp32s)(((srcBytes[2] >> 4) | ((Ipp32u)srcBytes[3] << 4)) & 0x3FFu);
        coeffs[3] = (Ipp32s)(((srcBytes[3] >> 6) | ((Ipp32u)srcBytes[4] << 2)) & 0x3FFu);
    }
}

// bitlen 13: 8 coefficients in 13 bytes
IPPCP_INLINE void cp_ml_packGroup13(const Ipp32s* coeffsIn, Ipp32s base, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 8; group++) {
        Ipp8u* dstBytes      = packedOut + 13 * group;
        const Ipp32s* coeffs = coeffsIn + 8 * group;
        Ipp32u field0        = (Ipp32u)(base - coeffs[0]) & 0x1FFFu;
        Ipp32u field1        = (Ipp32u)(base - coeffs[1]) & 0x1FFFu;
        Ipp32u field2        = (Ipp32u)(base - coeffs[2]) & 0x1FFFu;
        Ipp32u field3        = (Ipp32u)(base - coeffs[3]) & 0x1FFFu;
        Ipp32u field4        = (Ipp32u)(base - coeffs[4]) & 0x1FFFu;
        Ipp32u field5        = (Ipp32u)(base - coeffs[5]) & 0x1FFFu;
        Ipp32u field6        = (Ipp32u)(base - coeffs[6]) & 0x1FFFu;
        Ipp32u field7        = (Ipp32u)(base - coeffs[7]) & 0x1FFFu;

        dstBytes[0]  = (Ipp8u)(field0);
        dstBytes[1]  = (Ipp8u)((field0 >> 8) | (field1 << 5));
        dstBytes[2]  = (Ipp8u)((field1 >> 3));
        dstBytes[3]  = (Ipp8u)((field1 >> 11) | (field2 << 2));
        dstBytes[4]  = (Ipp8u)((field2 >> 6) | (field3 << 7));
        dstBytes[5]  = (Ipp8u)((field3 >> 1));
        dstBytes[6]  = (Ipp8u)((field3 >> 9) | (field4 << 4));
        dstBytes[7]  = (Ipp8u)((field4 >> 4));
        dstBytes[8]  = (Ipp8u)((field4 >> 12) | (field5 << 1));
        dstBytes[9]  = (Ipp8u)((field5 >> 7) | (field6 << 6));
        dstBytes[10] = (Ipp8u)((field6 >> 2));
        dstBytes[11] = (Ipp8u)((field6 >> 10) | (field7 << 3));
        dstBytes[12] = (Ipp8u)((field7 >> 5));
    }
}
IPPCP_INLINE void cp_ml_unpackGroup13(const Ipp8u* packed, Ipp32s base, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 8; group++) {
        const Ipp8u* srcBytes = packed + 13 * group;
        Ipp32s* coeffs        = coeffsOut + 8 * group;

        coeffs[0] = base - (Ipp32s)((srcBytes[0] | ((Ipp32u)srcBytes[1] << 8)) & 0x1FFFu);
        coeffs[1] = base - (Ipp32s)(((srcBytes[1] >> 5) | ((Ipp32u)srcBytes[2] << 3) |
                                     ((Ipp32u)srcBytes[3] << 11)) &
                                    0x1FFFu);
        coeffs[2] = base - (Ipp32s)(((srcBytes[3] >> 2) | ((Ipp32u)srcBytes[4] << 6)) & 0x1FFFu);
        coeffs[3] = base - (Ipp32s)(((srcBytes[4] >> 7) | ((Ipp32u)srcBytes[5] << 1) |
                                     ((Ipp32u)srcBytes[6] << 9)) &
                                    0x1FFFu);
        coeffs[4] = base - (Ipp32s)(((srcBytes[6] >> 4) | ((Ipp32u)srcBytes[7] << 4) |
                                     ((Ipp32u)srcBytes[8] << 12)) &
                                    0x1FFFu);
        coeffs[5] = base - (Ipp32s)(((srcBytes[8] >> 1) | ((Ipp32u)srcBytes[9] << 7)) & 0x1FFFu);
        coeffs[6] = base - (Ipp32s)(((srcBytes[9] >> 6) | ((Ipp32u)srcBytes[10] << 2) |
                                     ((Ipp32u)srcBytes[11] << 10)) &
                                    0x1FFFu);
        coeffs[7] = base - (Ipp32s)(((srcBytes[11] >> 3) | ((Ipp32u)srcBytes[12] << 5)) & 0x1FFFu);
    }
}

// bitlen 18: 4 coefficients in 9 bytes
IPPCP_INLINE void cp_ml_packGroup18(const Ipp32s* coeffsIn, Ipp32s base, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        Ipp8u* dstBytes      = packedOut + 9 * group;
        const Ipp32s* coeffs = coeffsIn + 4 * group;
        Ipp32u field0        = (Ipp32u)(base - coeffs[0]) & 0x3FFFFu;
        Ipp32u field1        = (Ipp32u)(base - coeffs[1]) & 0x3FFFFu;
        Ipp32u field2        = (Ipp32u)(base - coeffs[2]) & 0x3FFFFu;
        Ipp32u field3        = (Ipp32u)(base - coeffs[3]) & 0x3FFFFu;

        dstBytes[0] = (Ipp8u)(field0);
        dstBytes[1] = (Ipp8u)((field0 >> 8));
        dstBytes[2] = (Ipp8u)((field0 >> 16) | (field1 << 2));
        dstBytes[3] = (Ipp8u)((field1 >> 6));
        dstBytes[4] = (Ipp8u)((field1 >> 14) | (field2 << 4));
        dstBytes[5] = (Ipp8u)((field2 >> 4));
        dstBytes[6] = (Ipp8u)((field2 >> 12) | (field3 << 6));
        dstBytes[7] = (Ipp8u)((field3 >> 2));
        dstBytes[8] = (Ipp8u)((field3 >> 10));
    }
}
IPPCP_INLINE void cp_ml_unpackGroup18(const Ipp8u* packed, Ipp32s base, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 4; group++) {
        const Ipp8u* srcBytes = packed + 9 * group;
        Ipp32s* coeffs        = coeffsOut + 4 * group;

        coeffs[0] = base - (Ipp32s)((srcBytes[0] | ((Ipp32u)srcBytes[1] << 8) |
                                     ((Ipp32u)srcBytes[2] << 16)) &
                                    0x3FFFFu);
        coeffs[1] = base - (Ipp32s)(((srcBytes[2] >> 2) | ((Ipp32u)srcBytes[3] << 6) |
                                     ((Ipp32u)srcBytes[4] << 14)) &
                                    0x3FFFFu);
        coeffs[2] = base - (Ipp32s)(((srcBytes[4] >> 4) | ((Ipp32u)srcBytes[5] << 4) |
                                     ((Ipp32u)srcBytes[6] << 12)) &
                                    0x3FFFFu);
        coeffs[3] = base - (Ipp32s)(((srcBytes[6] >> 6) | ((Ipp32u)srcBytes[7] << 2) |
                                     ((Ipp32u)srcBytes[8] << 10)) &
                                    0x3FFFFu);
    }
}

// bitlen 20: 2 coefficients in 5 bytes
IPPCP_INLINE void cp_ml_packGroup20(const Ipp32s* coeffsIn, Ipp32s base, Ipp8u* packedOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        Ipp8u* dstBytes      = packedOut + 5 * group;
        const Ipp32s* coeffs = coeffsIn + 2 * group;
        Ipp32u field0        = (Ipp32u)(base - coeffs[0]) & 0xFFFFFu;
        Ipp32u field1        = (Ipp32u)(base - coeffs[1]) & 0xFFFFFu;

        dstBytes[0] = (Ipp8u)(field0);
        dstBytes[1] = (Ipp8u)((field0 >> 8));
        dstBytes[2] = (Ipp8u)((field0 >> 16) | (field1 << 4));
        dstBytes[3] = (Ipp8u)((field1 >> 4));
        dstBytes[4] = (Ipp8u)((field1 >> 12));
    }
}
IPPCP_INLINE void cp_ml_unpackGroup20(const Ipp8u* packed, Ipp32s base, Ipp32s* coeffsOut)
{
    for (Ipp32u group = 0; group < CP_ML_N / 2; group++) {
        const Ipp8u* srcBytes = packed + 5 * group;
        Ipp32s* coeffs        = coeffsOut + 2 * group;

        coeffs[0] = base - (Ipp32s)((srcBytes[0] | ((Ipp32u)srcBytes[1] << 8) |
                                     ((Ipp32u)srcBytes[2] << 16)) &
                                    0xFFFFFu);
        coeffs[1] = base - (Ipp32s)(((srcBytes[2] >> 4) | ((Ipp32u)srcBytes[3] << 4) |
                                     ((Ipp32u)srcBytes[4] << 12)) &
                                    0xFFFFFu);
    }
}

// Algorithm 16 SimpleBitPack(𝑤, 𝑏)
IPPCP_INLINE void cp_ml_simpleBitPack(const IppPoly* w, const Ipp32u bitlen_b, Ipp8u* out)
{
    switch (bitlen_b) {
    case 4:
        cp_ml_packSimpleGroup4(w->values, out);
        break;
    case 6:
        cp_ml_packSimpleGroup6(w->values, out);
        break;
    case 10:
        cp_ml_packSimpleGroup10(w->values, out);
        break;
    default:
        for (Ipp32u i = 0; i < 32 * bitlen_b; i++) {
            out[i] = 0;
        }
        break;
    }
}

// Algorithm 17 BitPack(𝑤, 𝑎, 𝑏)
IPPCP_INLINE void cp_ml_bitPack(const IppPoly* w, Ipp32s b, Ipp32u bitlen_ab, Ipp8u* out)
{
    switch (bitlen_ab) {
    case 3:
        cp_ml_packGroup3(w->values, b, out);
        break;
    case 4:
        cp_ml_packGroup4(w->values, b, out);
        break;
    case 13:
        cp_ml_packGroup13(w->values, b, out);
        break;
    case 18:
        cp_ml_packGroup18(w->values, b, out);
        break;
    case 20:
        cp_ml_packGroup20(w->values, b, out);
        break;
    default:
        for (Ipp32u i = 0; i < 32 * bitlen_ab; i++) {
            out[i] = 0;
        }
        break;
    }
}

// Algorithm 18 SimpleBitUnpack(v, b); length of v = 32 * bitlen b
IPPCP_INLINE void cp_ml_simpleBitUnpack(const Ipp8u* v, Ipp32u bitlen_b, IppPoly* out)
{
    switch (bitlen_b) {
    case 4:
        cp_ml_unpackSimpleGroup4(v, out->values);
        break;
    case 6:
        cp_ml_unpackSimpleGroup6(v, out->values);
        break;
    case 10:
        cp_ml_unpackSimpleGroup10(v, out->values);
        break;
    default:
        for (Ipp32u i = 0; i < CP_ML_N; i++) {
            out->values[i] = 0;
        }
        break;
    }
}

// Algorithm 19 BitUnpack(𝑣, 𝑎, 𝑏)
IPPCP_INLINE void cp_ml_bitUnpack(const Ipp8u* v, Ipp32s b, Ipp32u bitlen_ab, IppPoly* out)
{
    switch (bitlen_ab) {
    case 3:
        cp_ml_unpackGroup3(v, b, out->values);
        break;
    case 4:
        cp_ml_unpackGroup4(v, b, out->values);
        break;
    case 13:
        cp_ml_unpackGroup13(v, b, out->values);
        break;
    case 18:
        cp_ml_unpackGroup18(v, b, out->values);
        break;
    case 20:
        cp_ml_unpackGroup20(v, b, out->values);
        break;
    default:
        for (Ipp32u i = 0; i < CP_ML_N; i++) {
            out->values[i] = 0;
        }
        break;
    }
}

// Algorithm 20 HintBitPack(𝐡)
IPPCP_INLINE void cp_ml_hintBitPack(const IppPoly* h, Ipp8u omega, Ipp8u k, Ipp8u* out)
{
    for (Ipp32u i = 0; i < (Ipp32u)omega + k; i++) {
        out[i] = 0;
    }
    Ipp8u index = 0;
    for (Ipp8u i = 0; i < k; ++i) {
        for (Ipp32u j = 0; j < CP_ML_N; ++j) {
            if (h[i].values[j] != 0) {
                out[index] = (Ipp8u)j;
                index++;
            }
        }
        out[omega + i] = index;
    }
}

// Algorithm 21 HintBitUnpack(𝑦)
IPPCP_INLINE IppStatus cp_ml_hintBitUnpack(const Ipp8u* y, Ipp8u omega, Ipp8u k, IppPoly* h)
{
    Ipp8u index = 0;
    for (Ipp8u i = 0; i < k; ++i) {
        for (Ipp32u j = 0; j < CP_ML_N; ++j) {
            h[i].values[j] = 0;
        }
        if (y[omega + i] < index || y[omega + i] > omega) {
            return ippStsOutOfRangeErr;
        }
        Ipp8u first = index;
        while (index < y[omega + i]) {
            if (index > first) {
                if (y[index - 1] >= y[index]) {
                    return ippStsOutOfRangeErr;
                }
            }
            h[i].values[y[index]] = 1;
            index++;
        }
    }
    for (Ipp8u i = index; i < omega; ++i) {
        if (y[i] != 0) {
            return ippStsOutOfRangeErr;
        }
    }
    return ippStsNoErr;
}

// =============================================
// 7.2 Encodings of ML-DSA Keys and Signatures
// =============================================

// Algorithm 22 pkEncode(rho, t1)
IPPCP_INLINE void cp_ml_pkEncode(const Ipp8u* rho,
                                 const IppPoly* t1,
                                 Ipp8u* pk,
                                 IppsMLDSAState* mldsaCtx)
{
    // Copy rho
    CopyBlock(rho, pk, 32);

    // Encode t1
    Ipp8u* pEncodedT1 = pk + 32;

    for (Ipp8u i = 0; i < mldsaCtx->params.k; i++) {
        cp_ml_simpleBitPack(t1 + i,
                            CP_ML_DSA_BITLEN_Q_D,
                            pEncodedT1 + i * 32 * CP_ML_DSA_BITLEN_Q_D);
    }
}

// Algorithm 23 pkDecode(𝑝𝑘)
IPPCP_INLINE void cp_ml_pkDecode(const Ipp8u* pk, IppPoly* t1, IppsMLDSAState* mldsaCtx)
{
    // Decode t1
    const Ipp8u* pEncodedT1 = pk + 32;
    for (Ipp8u i = 0; i < mldsaCtx->params.k; i++) {
        cp_ml_simpleBitUnpack(pEncodedT1 + i * 32 * CP_ML_DSA_BITLEN_Q_D,
                              CP_ML_DSA_BITLEN_Q_D,
                              t1 + i);
    }
}

// Algorithm 24 skEncode(𝜌, 𝐾, 𝑡𝑟, 𝐬1, 𝐬2, 𝐭0)
IPPCP_INLINE void cp_ml_skEncode(const Ipp8u* rho,
                                 const Ipp8u* K,
                                 const Ipp8u* tr,
                                 const IppPoly* s1,
                                 const IppPoly* s2,
                                 const IppPoly* t0,
                                 Ipp8u* sk,
                                 IppsMLDSAState* mldsaCtx)
{
    Ipp16u sk_position = 0;

    CopyBlock(rho, sk, 32);
    sk_position = (Ipp16u)(sk_position + 32);

    CopyBlock(K, sk + sk_position, 32);
    sk_position = (Ipp16u)(sk_position + 32);

    CopyBlock(tr, sk + sk_position, 64);
    sk_position = (Ipp16u)(sk_position + 64);

    Ipp8u l            = mldsaCtx->params.l;
    Ipp8u k            = mldsaCtx->params.k;
    Ipp8u eta          = mldsaCtx->params.eta;
    Ipp8u bitlen_2_eta = CP_ML_DSA_BITLEN_2ETA(eta);

    for (Ipp8u i = 0; i < l; i++) {
        cp_ml_bitPack(s1 + i, eta, bitlen_2_eta, sk + sk_position + i * 32 * bitlen_2_eta);
    }
    sk_position = (Ipp16u)(sk_position + l * 32 * bitlen_2_eta);

    for (Ipp8u i = 0; i < k; i++) {
        cp_ml_bitPack(s2 + i, eta, bitlen_2_eta, sk + sk_position + i * 32 * bitlen_2_eta);
    }
    sk_position = (Ipp16u)(sk_position + k * 32 * bitlen_2_eta);

    Ipp32s value = 1 << (CP_ML_DSA_D - 1);
    for (Ipp8u i = 0; i < k; i++) {
        cp_ml_bitPack(t0 + i, value, CP_ML_DSA_D, sk + sk_position + i * 32 * CP_ML_DSA_D);
    }
}

// Algorithm 25 skDecode(𝑠𝑘)
IPPCP_INLINE void cp_ml_skDecode(const Ipp8u* sk,
                                 Ipp8u* rho,
                                 Ipp8u* K,
                                 Ipp8u* tr,
                                 IppPoly* s1,
                                 IppPoly* s2,
                                 IppPoly* t0,
                                 IppsMLDSAState* mldsaCtx)
{
    Ipp16u sk_position = 0;
    CopyBlock(sk, rho, 32);
    sk_position = (Ipp16u)(sk_position + 32);

    CopyBlock(sk + sk_position, K, 32);
    sk_position = (Ipp16u)(sk_position + 32);

    CopyBlock(sk + sk_position, tr, 64);
    sk_position = (Ipp16u)(sk_position + 64);

    Ipp8u l            = mldsaCtx->params.l;
    Ipp8u k            = mldsaCtx->params.k;
    Ipp8u eta          = mldsaCtx->params.eta;
    Ipp8u bitlen_2_eta = CP_ML_DSA_BITLEN_2ETA(eta);

    for (Ipp8u i = 0; i < l; i++) {
        cp_ml_bitUnpack(sk + sk_position + i * 32 * bitlen_2_eta, eta, bitlen_2_eta, s1 + i);
    }
    sk_position = (Ipp16u)(sk_position + l * 32 * bitlen_2_eta);

    for (Ipp8u i = 0; i < k; i++) {
        cp_ml_bitUnpack(sk + sk_position + i * 32 * bitlen_2_eta, eta, bitlen_2_eta, s2 + i);
    }
    sk_position = (Ipp16u)(sk_position + k * 32 * bitlen_2_eta);

    Ipp32s value = 1 << (CP_ML_DSA_D - 1);
    for (Ipp8u i = 0; i < k; i++) {
        cp_ml_bitUnpack(sk + sk_position + i * 32 * CP_ML_DSA_D, value, CP_ML_DSA_D, t0 + i);
    }
}

// Algorithm 26 sigEncode(̃𝐳, 𝐡)
IPPCP_INLINE void cp_ml_sigEncode(const IppPoly* z,
                                  const IppPoly* h,
                                  Ipp8u* sig,
                                  IppsMLDSAState* mldsaCtx)
{
    Ipp8u lambda_4        = mldsaCtx->params.lambda_div_4;
    Ipp8u l               = mldsaCtx->params.l;
    Ipp32s gamma_1        = mldsaCtx->params.gamma_1;
    Ipp8u bitlen_2_gamma1 = CP_ML_DSA_BITLEN_2GAMMA1(gamma_1);

    // Encode z
    Ipp8u* pEncodedSig = sig + lambda_4;
    for (Ipp8u i = 0; i < l; i++) {
        cp_ml_bitPack(z + i, gamma_1, bitlen_2_gamma1, pEncodedSig + i * 32 * bitlen_2_gamma1);
    }
    pEncodedSig += l * 32 * bitlen_2_gamma1;

    // Encode h
    cp_ml_hintBitPack(h, mldsaCtx->params.omega, mldsaCtx->params.k, pEncodedSig);
}

// Algorithm 27 sigDecode(𝜎)
IPPCP_INLINE IppStatus cp_ml_sigDecode(const Ipp8u* sig,
                                       IppPoly* z,
                                       IppPoly* h,
                                       IppsMLDSAState* mldsaCtx)
{
    IppStatus sts = ippStsErr;

    Ipp8u lambda_4        = mldsaCtx->params.lambda_div_4;
    Ipp8u l               = mldsaCtx->params.l;
    Ipp32s gamma_1        = mldsaCtx->params.gamma_1;
    Ipp8u bitlen_2_gamma1 = CP_ML_DSA_BITLEN_2GAMMA1(gamma_1);

    // Decode z
    const Ipp8u* pEncodedSig = sig + lambda_4;
    for (Ipp8u i = 0; i < l; i++) {
        cp_ml_bitUnpack(pEncodedSig + i * 32 * bitlen_2_gamma1, gamma_1, bitlen_2_gamma1, z + i);
    }
    pEncodedSig += l * 32 * bitlen_2_gamma1;

    // Decode h
    sts = cp_ml_hintBitUnpack(pEncodedSig, mldsaCtx->params.omega, mldsaCtx->params.k, h);

    return sts;
}

// Algorithm 28 w1Encode(𝐰1)
IPPCP_INLINE void cp_ml_w1Encode(const IppPoly* w1, Ipp8u* w1_, IppsMLDSAState* mldsaCtx)
{
    const Ipp8u bitlen = CP_ML_DSA_BITLEN_W1(mldsaCtx->params.gamma_2);
    // Encode w1 into w1_
    for (Ipp32u i = 0; i < mldsaCtx->params.k; ++i) {
        cp_ml_simpleBitPack(w1 + i, bitlen, w1_ + i * 32 * bitlen);
    }
}

// =============================================
// 7.4 High-Order and Low-Order Bits and Hints
// =============================================

/*
// Barrett reduction for fixed n = q
//   res = x mod n, where bitsize(x) <= 2*k and bitsize(n) <= k.
//
// Input:  number to be reduced of maximum size 24 bits
// Output: number in Z_{q}
*/

IPPCP_INLINE Ipp32s cp_ml_barrettReduce(Ipp64s x)
{
    const Ipp32s CP_ML_BARRETT_K = 24;
    // b^(2*k) = 2^48
    const Ipp64s CP_ML_BARRETT_B_POW_2xK = ((Ipp64s)1 << (2 * CP_ML_BARRETT_K));
    // Pre-computed mu = floor(b^(2*k)/n)
    const Ipp64s mu = ((Ipp64s)(CP_ML_BARRETT_B_POW_2xK / CP_ML_DSA_Q));
    // 1. t = floor((mu*x)/2^24)
    Ipp64s t = (Ipp64s)((mu * (Ipp64s)x) >> (2 * CP_ML_BARRETT_K));
    // 2. t = floor((mu*x)/2^24) * n
    t = t * CP_ML_DSA_Q;
    // 3. res = x - floor((mu*x)/2^24)*n
    Ipp32s res = (Ipp32s)(x - t);

    // 4. if res >= n then res -= n. The mask uses a comparison, not a sign shift:
    // right-shifting a negative signed value is implementation-defined.
    res -= CP_ML_DSA_Q;
    res += (-(Ipp32s)(res < 0)) & CP_ML_DSA_Q;
    res += (-(Ipp32s)(res < 0)) & CP_ML_DSA_Q;

    return res;
}

IPPCP_INLINE Ipp32s cp_ml_montgomeryReduce(Ipp64s a);

// Calculates a mod q with approximation of division by q using shifts: q is ~2^23
IPPCP_INLINE Ipp32s cp_ml_simplifiedBarrettReduce(Ipp32s a)
{
    Ipp64s t = (a + (1 << 22)) >> 23;
    t        = a - t * CP_ML_DSA_Q;
    return (Ipp32s)t;
}

// Algorithm 35 Power2Round(𝑟)
IPPCP_INLINE void cp_ml_power2RoundVector(const IppPoly* r, IppPoly* r0, IppPoly* r1, Ipp32s k)
{
    for (Ipp8u i = 0; i < k; i++) {
        for (Ipp32u j = 0; j < CP_ML_N; j++) {
            Ipp32s r_       = cp_ml_barrettReduce(r[i].values[j]);
            r0[i].values[j] = r_ & ((1 << CP_ML_DSA_D) - 1);
            if (r0[i].values[j] > (1 << (CP_ML_DSA_D - 1))) {
                r0[i].values[j] -= (1 << CP_ML_DSA_D);
            }
            r1[i].values[j] = (r_ - r0[i].values[j]) >> CP_ML_DSA_D;
        }
    }
}

// Algorithm 36 Decompose(𝑟)
IPPCP_INLINE void cp_ml_decompose(Ipp32s r, Ipp32s gamma_2, Ipp32s* r0, Ipp32s* r1)
{
    Ipp32s reduced = cp_ml_barrettReduce((Ipp64s)r);

    // Division-free high-bits (r1): replaces two integer divides by 2*gamma_2 with a
    // multiply-shift, per bound. Bit-identical to (reduced / (2*gamma_2)) with the (Q-1) wrap
    // special case folded in, verified exhaustively over [0,Q) for both gamma_2 values.
    // Also removes a constant-time hazard (data-dependent divide -> straight-line).
    //
    // The constants are fixed-point reciprocals of 2*gamma_2/128, matching the FIPS 204
    // reference implementation's decompose(). gamma_2 == 261888 (ML-DSA-65/87) or 95232
    // (ML-DSA-44), so 2*gamma_2 == 523776 or 190464:
    //   gamma_2 = (Q-1)/32 = 261888 (ML-DSA-65/87): 1025/2^22  ~ 128/523776, r1 in [0,15]
    //   gamma_2 = (Q-1)/88 =  95232 (ML-DSA-44):   11275/2^24  ~ 128/190464, r1 in [0,43]
    // The added (1 << 21) / (1 << 23) round to nearest. Only reduced == Q-1 lands one step
    // past the top interval (16 resp. 44); the mask below folds that case back to 0.
    Ipp32s highBits = (reduced + 127) >> 7;
    if (gamma_2 == (CP_ML_DSA_Q - 1) / 32) {
        highBits = (highBits * 1025 + (1 << 21)) >> 22;
        highBits &= 15;                          // 16 -> 0
    } else if (gamma_2 == (CP_ML_DSA_Q - 1) / 88) {
        highBits = (highBits * 11275 + (1 << 23)) >> 24;
        highBits &= ~(-(Ipp32s)(highBits > 43)); // 44 -> 0
    } else {
        *r0 = 0;
        *r1 = 0;
        return;
    }

    // Low-bits (r0) = centered remainder; branch-free (Q-1) wrap correction. The masks use a
    // comparison rather than a sign shift: right-shifting a negative signed value is
    // implementation-defined, while (-(Ipp32s)(a > b)) is fully defined and compiles to the
    // same setcc + neg + and, so both stay branch-free and vectorizable.
    Ipp32s lowBits = reduced - highBits * 2 * gamma_2;
    lowBits -= (-(Ipp32s)(lowBits > (CP_ML_DSA_Q - 1) / 2)) & CP_ML_DSA_Q;

    *r0 = lowBits;
    *r1 = highBits;
}

// Algorithm 37 HighBits(𝑟)
IPPCP_INLINE void cp_ml_highBitsVector(IppPoly* r, Ipp32s gamma_2, IppPoly* r1, Ipp32s k)
{
    Ipp32s r0;
    for (Ipp8u i = 0; i < k; i++) {
        for (Ipp32u j = 0; j < CP_ML_N; ++j) {
            cp_ml_decompose(r[i].values[j], gamma_2, &r0, &r1[i].values[j]);
        }
    }
}

// Algorithm 38 LowBits(𝑟)
IPPCP_INLINE void cp_ml_lowBits(IppPoly* r, Ipp32s gamma_2, IppPoly* r0)
{
    Ipp32s r1;
    for (Ipp32u j = 0; j < CP_ML_N; ++j) {
        cp_ml_decompose(r->values[j], gamma_2, &r0->values[j], &r1);
    }
}

// Algorithm 39 MakeHint(𝑧, 𝑟)
IPPCP_INLINE Ipp32s cp_ml_makeHint(Ipp32s z, Ipp32s r, Ipp32s gamma_2)
{
    Ipp32s r1, v1, r0;
    // high bits of r
    cp_ml_decompose(r, gamma_2, &r0, &r1);
    // high bits of r + z
    cp_ml_decompose(r + z, gamma_2, &r0, &v1);
    return (r1 != v1) ? 1 : 0;
}

// Algorithm 40 UseHint(h, r)
IPPCP_INLINE void cp_ml_useHintVector(IppPoly* h,
                                      IppPoly* r,
                                      IppPoly* out,
                                      Ipp32s gamma_2,
                                      Ipp32s k)
{
    Ipp32s m = (CP_ML_DSA_Q - 1) / (2 * gamma_2); // m == 44 (ML-DSA-44) or 16 (others 2)
    Ipp32s r0, r1;
    for (Ipp8u i = 0; i < k; i++) {
        for (Ipp32u j = 0; j < CP_ML_N; j++) {
            cp_ml_decompose(r[i].values[j], gamma_2, &r0, &r1);

            if (h[i].values[j] == 1) {
                if (r0 > 0) {
                    r1 = (m == 16 ? (r1 + 1) & 15 : (r1 + 1) % m);
                } else {
                    r1 = (m == 16 ? (r1 - 1) & 15 : (r1 - 1) % m);
                    if (r1 < 0) {
                        r1 += m;
                    }
                }
            }
            out[i].values[j] = r1;
        }
    }
}

// =============================================
// 7.5 NTT and NTT^{-1}
// =============================================

// Algorithm 41 NTT(w)
#define cp_ml_NTT OWNAPI(cp_ml_NTT)
IPP_OWN_DECL(void, cp_ml_NTT, (IppPoly * f))

// Algorithm 42 NTT^−1(w)
#define cp_ml_inverseNTT OWNAPI(cp_ml_inverseNTT)
IPP_OWN_DECL(void, cp_ml_inverseNTT, (IppPoly * f, int addq))


IPPCP_INLINE void cp_ml_NTT_output(const IppPoly* in, IppPoly* out)
{
    for (Ipp32u i = 0; i < CP_ML_N; ++i) {
        out->values[i] = in->values[i];
    }
    cp_ml_NTT(out);
}

// =============================================
// 7.6 Arithmetic Under NTT
// =============================================

// Algorithm 44 AddNTT(𝑎,̂𝑏)
IPPCP_INLINE void cp_ml_addNTT(const IppPoly* a, const IppPoly* b, IppPoly* c)
{
    for (Ipp32u i = 0; i < CP_ML_N; i++) {
        // pC[i] = (pA[i] + pB[i]) % CP_ML_DSA_Q;
        c->values[i] = cp_ml_simplifiedBarrettReduce(a->values[i] + b->values[i]);
    }
}

IPPCP_INLINE void cp_ml_subNTT(const IppPoly* a, const IppPoly* b, IppPoly* c)
{
    for (Ipp32u i = 0; i < CP_ML_N; i++) {
        c->values[i] = cp_ml_simplifiedBarrettReduce(a->values[i] - b->values[i]);
    }
}

IPPCP_INLINE void cp_ml_scalarNTT(const IppPoly* a, IppPoly* b, Ipp32s c)
{
    for (Ipp32u i = 0; i < CP_ML_N; i++) {
        b->values[i] = a->values[i] * c;
    }
}

// Algorithm 45 MultiplyNTT(𝑎,̂𝑏)
#define cp_ml_multiplyNTT OWNAPI(cp_ml_multiplyNTT)
IPP_OWN_DECL(void, cp_ml_multiplyNTT, (const IppPoly* a, const IppPoly* b, IppPoly* c))


// Algorithm 48 MatrixVectorNTT(𝐌,̂ 𝐯)
IPPCP_INLINE void cp_ml_matrixVectorNTT(IppPoly* M, IppPoly* v, IppPoly* w, Ipp32s l, Ipp32s k)
{
    IppPoly temp;
    for (Ipp32s i = 0; i < k; i++) {
        // w[i] <- 0
        for (Ipp32u idx = 0; idx < CP_ML_N; idx++) {
            w[i].values[idx] = 0;
        }
        for (Ipp32s j = 0; j < l; j++) {
            cp_ml_multiplyNTT(M + (i * l + j), v + j, &temp);
            cp_ml_addNTT(w + i, &temp, w + i);
        }
    }
}

// =============================================
// Appendix A — Montgomery Multiplication
// =============================================

// Algorithm 49 MontgomeryReduce(a)
IPPCP_INLINE Ipp32s cp_ml_montgomeryReduce(Ipp64s a)
{
    Ipp64s q_inv = 58728449; // -q^(-1) mod 2^32

    // Only the low 32 bits of a*q_inv are used. The signed 64-bit product overflows
    // (|a| reaches ~2^45, q_inv ~2^26 -> ~2^71 > INT64_MAX = UB), so compute it as
    // unsigned wraparound: well-defined and yields the same low 32 bits.
    Ipp32s t = (Ipp32s)(Ipp32u)((Ipp64u)a * (Ipp64u)q_inv);
    t        = (Ipp32s)((a - (Ipp64s)t * CP_ML_DSA_Q) >> 32);
    return t;
}

// =============================================
// Out of Spec
// =============================================

// Calculate Infinity norm of polynomial vector: ||poly||
// max_(0≤𝑖<𝑚) (max_(0≤𝑖<256) (|w mod +- q|))
IPPCP_INLINE Ipp32s cp_ml_polyInfinityNormCheck(const IppPoly* poly, Ipp32s size)
{
    Ipp32s norm = 0;
    for (Ipp32s i = 0; i < size; i++) {
        for (Ipp32u j = 0; j < CP_ML_N; j++) {
            Ipp32s val = poly[i].values[j];
            if (val < 0) {
                val = -val;
            }
            if (val > norm) {
                norm = val;
            }
        }
    }
    return norm;
}

// count how much 1 in the memory
IPPCP_INLINE Ipp32s cp_ml_countOnes(const IppPoly* poly, Ipp32s size)
{
    Ipp32s count = 0;
    for (Ipp32s i = 0; i < size; i++) {
        for (Ipp32u j = 0; j < CP_ML_N; j++) {
            count += poly[i].values[j];
        }
    }
    return count;
}

#define cp_ml_sampleInBall OWNAPI(cp_ml_sampleInBall)
IPP_OWN_DECL(IppStatus,
             cp_ml_sampleInBall,
             (const Ipp8u* rho, IppPoly* c, IppsMLDSAState* mldsaCtx))

#if (_IPP32E >= _IPP32E_L9)

/* Squeeze sizes of the 4-way samplers: 86 three-byte triples, 512 half-byte candidates */
#define CP_ML_DSA_SAMPLENTT_BUFF_SIZE    (258)
#define CP_ML_DSA_BOUNDED_POLY_BUFF_SIZE (256)

/* Scratch for the 4-way sampler state and squeezed blocks, taken from the storage buffer
   instead of the stack */
#define CP_ML_DSA_REJNTT_MB4_SCRATCH     (STATE_x4_SIZE + 4 * CP_ML_DSA_SAMPLENTT_BUFF_SIZE)
#define CP_ML_DSA_REJBOUNDED_MB4_SCRATCH (STATE_x4_SIZE + 4 * CP_ML_DSA_BOUNDED_POLY_BUFF_SIZE)

#define cp_ml_rejNTTPoly_MB4 OWNAPI(cp_ml_rejNTTPoly_MB4)
IPP_OWN_DECL(IppStatus,
             cp_ml_rejNTTPoly_MB4,
             (Ipp8u * rho1,
              Ipp8u* rho2,
              Ipp8u* rho3,
              Ipp8u* rho4,
              Ipp32s numBuffers,
              IppPoly* a,
              IppsMLDSAState* mldsaCtx))

#define cp_ml_rejBoundedPoly_MB4 OWNAPI(cp_ml_rejBoundedPoly_MB4)
IPP_OWN_DECL(IppStatus,
             cp_ml_rejBoundedPoly_MB4,
             (Ipp8u * rho1,
              Ipp8u* rho2,
              Ipp8u* rho3,
              Ipp8u* rho4,
              Ipp32s numBuffers,
              IppPoly* s,
              IppsMLDSAState* mldsaCtx))

#else

#define cp_ml_rejNTTPoly OWNAPI(cp_ml_rejNTTPoly)
IPP_OWN_DECL(IppStatus, cp_ml_rejNTTPoly, (Ipp8u * rho, IppPoly* a, IppsMLDSAState* mldsaCtx))

#define cp_ml_rejBoundedPoly OWNAPI(cp_ml_rejBoundedPoly)
IPP_OWN_DECL(IppStatus, cp_ml_rejBoundedPoly, (Ipp8u * rho, IppPoly* a, IppsMLDSAState* mldsaCtx))

#endif // (_IPP32E >= _IPP32E_L9)

#define cp_ml_expandA OWNAPI(cp_ml_expandA)
IPP_OWN_DECL(IppStatus,
             cp_ml_expandA,
             (const Ipp8u* rho, IppPoly* matrixA, IppsMLDSAState* mldsaCtx))

#define cp_ml_expandS OWNAPI(cp_ml_expandS)
IPP_OWN_DECL(IppStatus,
             cp_ml_expandS,
             (Ipp8u * rho, IppPoly* s1, IppPoly* s2, IppsMLDSAState* mldsaCtx))

#define cp_ml_expandMask OWNAPI(cp_ml_expandMask)
IPP_OWN_DECL(IppStatus,
             cp_ml_expandMask,
             (Ipp8u * rho, Ipp32u mu, IppPoly* out, IppsMLDSAState* mldsaCtx))

#define cp_ml_expandMatrixMultiplyVectorNTT OWNAPI(cp_ml_expandMatrixMultiplyVectorNTT)
IPP_OWN_DECL(IppStatus,
             cp_ml_expandMatrixMultiplyVectorNTT,
             (const Ipp8u* rho, IppPoly* v, IppPoly* out, IppsMLDSAState* mldsaCtx))

// =============================================
// 6. Internal functions (keygen, sign, verify)
// =============================================

#define cp_MLDSA_keyGen_internal OWNAPI(cp_MLDSA_keyGen_internal)
IPP_OWN_DECL(IppStatus,
             cp_MLDSA_keyGen_internal,
             (const Ipp8u* ksi, Ipp8u* pk, Ipp8u* sk, IppsMLDSAState* mldsaCtx))

#define cp_MLDSA_Sign_internal OWNAPI(cp_MLDSA_Sign_internal)
IPP_OWN_DECL(IppStatus,
             cp_MLDSA_Sign_internal,
             (const Ipp8u* M,
              Ipp32s msg_size,
              const Ipp8u* ctx,
              Ipp32s ctx_size,
              const Ipp8u* sk,
              Ipp8u* rnd,
              Ipp8u* sig,
              IppsMLDSAState* mldsaCtx))

#define cp_MLDSA_Verify_internal OWNAPI(cp_MLDSA_Verify_internal)
IPP_OWN_DECL(IppStatus,
             cp_MLDSA_Verify_internal,
             (const Ipp8u* M,
              Ipp32s msg_size,
              const Ipp8u* ctx,
              Ipp32s ctx_size,
              const Ipp8u* pk,
              const Ipp8u* sig,
              Ipp32s* is_valid,
              IppsMLDSAState* mldsaCtx))

#define cp_MLDSA_ComputeMu OWNAPI(cp_MLDSA_ComputeMu)
IPP_OWN_DECL(IppStatus,
             cp_MLDSA_ComputeMu,
             (const Ipp8u* M,
              Ipp32s msg_size,
              const Ipp8u* ctx,
              Ipp32s ctx_size,
              const Ipp8u* pk,
              Ipp8u* mu,
              IppsMLDSAState* mldsaCtx))

#define cp_MLDSA_VerifyCore OWNAPI(cp_MLDSA_VerifyCore)
IPP_OWN_DECL(IppStatus,
             cp_MLDSA_VerifyCore,
             (const Ipp8u* mu,
              const Ipp8u* pk,
              const Ipp8u* sig,
              Ipp32s* is_valid,
              IppsMLDSAState* mldsaCtx))

#endif // #ifndef _IPPCP_ML_DSA_H_
