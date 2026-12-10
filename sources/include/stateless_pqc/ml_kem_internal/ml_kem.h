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

#ifndef _IPPCP_ML_KEM_H_
#define _IPPCP_ML_KEM_H_

#include "owndefs.h"
#include "pcptool.h"

typedef struct {
    Ipp8u* pStorageData;   // pointer to the actual memory (placed in the working buffers)
    Ipp64s bytesCapacity;  // bytesize of the storage for current operation
    Ipp64s bytesUsed;      // number of used bytes in the storage for current operation
    Ipp64s keyGenCapacity; // total bytesize of the storage for keyGen operation
    Ipp64s encapsCapacity; // total bytesize of the storage for encaps operation
    Ipp64s decapsCapacity; // total bytesize of the storage for decaps operation
} _cpMLKEMStorage;

#define POLY_VALUE_T Ipp16s
#define STORAGE_T    _cpMLKEMStorage

#include "stateless_pqc/common.h"

/*
 * Optimized code paths per CPU target; the scalar code below stays for the others (mx, ia32):
 *   MLKEM_OPT_KECCAK   matrix A, the PRFs and the one-stream hashes in parallel Keccak lanes
 *                      (8 lanes in zmm, 4 in ymm), keccak_lanes.c
 *   MLKEM_OPT_NTT      AVX-512 NTT, invNTT, basemul, poly helpers
 *   MLKEM_OPT_PACK     AVX-512 pack, Compress, CBD
 *   MLKEM_OPT_AVX2     the same in AVX2
 *   MLKEM_OPT_C        portable C kernels; with MLKEM_OPT_AVX2 it only turns on the
 *                      polynomial-level pack calls (cp_polyCompress, ...)
 *   MLKEM_OPT_MATVEC   matrix-vector products with int32 sums (cp_basemulAcc)
 *   MLKEM_OPT_DREORDER Decaps: Decrypt and G first, then one lane pass (pays off with 8 lanes)
 *   MLKEM_OPT_KL1      a lane batch with one busy lane runs on a one-stream permutation
 */
#if (_IPP32E >= _IPP32E_K0)
#define MLKEM_OPT_KECCAK
#define MLKEM_OPT_NTT
#define MLKEM_OPT_PACK
#define MLKEM_OPT_MATVEC
#define MLKEM_OPT_DREORDER
#define MLKEM_OPT_KL1
#elif (_IPP32E >= _IPP32E_L9)
#define MLKEM_OPT_KECCAK
#define MLKEM_OPT_C
#define MLKEM_OPT_AVX2
#define MLKEM_OPT_MATVEC
#elif (_IPP32E >= _IPP32E_Y8)
#define MLKEM_OPT_C
#define MLKEM_OPT_MATVEC
#endif

typedef struct {
    Ipp16u n;
    Ipp16u q;
    Ipp8u k;
    Ipp8u eta1;
    Ipp8u eta2;
    Ipp16u d_u;
    Ipp8u d_v;
} _cpMLKEMParams;

struct _cpMLKEMState {
    _cpMLKEMParams params;   // ML KEM parameters
    Ipp32u idCtx;            // state's Id
    _cpMLKEMStorage storage; // management of the temporary data storage(variables, hash states)
    Ipp16u* pA;              // pointer to pre-calculated A matrix, stored at the end of the state
    /* Extra memory is allocated right after the state by ippsMLKEM_GetSize()
       to store data useful for the algorithm's optimization */
};

/*
 * Stuff enumerator used to conditionally apply NTT transformation
 * to a generated vector
 */
typedef enum { nttTransform, noNttTransform } nttTransformFlag;

/*
 * Stuff enumerator used in cp_matrixAGen() to conditionally generate
 * transposed matrix A
 */
typedef enum { matrixAOrigin, matrixATransposed } matrixAGenType;

/* State ID set\check helpers */
#define CP_ML_KEM_SET_ID(pCtx)   ((pCtx)->idCtx = (Ipp32u)idCtxMLKEM ^ (Ipp32u)IPP_UINT_PTR(pCtx))
#define CP_ML_KEM_VALID_ID(pCtx) ((((pCtx)->idCtx) ^ (Ipp32u)IPP_UINT_PTR(pCtx)) == idCtxMLKEM)

/* ML-KEM constants */
#define CP_ML_KEM_Q            (3329)
#define CP_ML_KEM_N            CP_ML_N
#define CP_ML_KEM_ETA2         (2)
#define CP_ML_KEM_ETA_MAX      (3)
#define CP_RAND_DATA_BYTES     (32)
#define CP_SHARED_SECRET_BYTES (32)

#define CP_ML_KEM_ALIGNMENT CP_ML_ALIGNMENT

/* Matrix A access helper */
#define CP_MATRIX_A_GET_I_J(MATRIX_I_J, IDX_I, IDX_J) \
    (&(MATRIX_I_J)[(IDX_I) * mlkemCtx->params.k + (IDX_J)])

// Memory optimized implementation is only used for the old platforms
#ifndef CP_ML_KEM_MEMORY_OPTIMIZED
#if (_IPP32E >= _IPP32E_K0)
#define CP_ML_KEM_MEMORY_OPTIMIZED (0)
#else
#define CP_ML_KEM_MEMORY_OPTIMIZED (1)
#endif /* #if (_IPP32E >= _IPP32E_K0) */
#endif /* #ifndef CP_ML_KEM_MEMORY_OPTIMIZED */

//-------------------------------//
//      Internal data types
//-------------------------------//

/* Polynomial of 256 elements of Ipp16s */
typedef IppPoly Ipp16sPoly;

//-------------------------------//
//        Stuff functions
//-------------------------------//

#define CP_ML_KEM_MONT_R          (65536)
#define CP_ML_KEM_MONT_QINV_MOD_R (62209) // q^(-1) mod R
#define CP_ML_KEM_QINV16          (-3327) // q^(-1) mod R as int16, for 16-bit products
#define CP_ML_KEM_MONT_R2_MOD_Q   (1353)
/* constant * q^(-1) mod R as int16, the second factor of a 16-bit Montgomery product */
#define CP_ML_KEM_MONT_R2_QINV16 (20553)  // CP_ML_KEM_MONT_R2_MOD_Q
#define CP_ML_KEM_INTT_F_QINV16  (-10079) // 1441 = R^2 * 128^(-1) mod q, the invNTT factor

IPPCP_INLINE Ipp16s cp_MontReduce(Ipp32s x)
{
    Ipp16s m = (Ipp16s)((Ipp32u)x * (Ipp32u)CP_ML_KEM_MONT_QINV_MOD_R);
    Ipp16s t = (Ipp16s)((x - (Ipp32s)m * CP_ML_KEM_Q) >> 16);
    return t;
}

#if !defined(MLKEM_OPT_NTT) && !defined(MLKEM_OPT_C)
// Convert to Montgomery domain: a -> a*R mod q
IPPCP_INLINE void cp_vecToMont(Ipp16sPoly* vec)
{
    for (int i = 0; i < 256; i++) {
        vec->values[i] = cp_MontReduce((Ipp32s)vec->values[i] * CP_ML_KEM_MONT_R2_MOD_Q);
    }
}
#endif

/*
// Barrett reduction for fixed n = CP_ML_KEM_Q
//   res = x mod n, where bitsize(x) <= 2*k and bitsize(n) <= k.
//
//   Let k >= ceil(log2(n)) = 13, and base b = 2
//   Pre-computed mu = floor(b^(2*k)/n) = floor(2^26/3329) = 20158
//   1. t = floor(x*mu/b^(2*k))
//   2. t = floor(x*mu/b^(2*k)) * n
//   3. res = x - floor(x*mu/b^(2*k)) * n
//   4. if res >= n then res -= n
//   5. return res
//
// Input:  number to be reduced of maximum size 25 bits
// Output: number in Z_{q}, q = 3329
//
//  Before Barrett processing, input value x is mapped the to the positive values, after which
//      min x = (-(3328*3328)-3328) + (CP_ML_KEM_Q * CP_ML_KEM_Q) -> 3329 (12 bits)
//      max x = (3328*3328+3328) + (CP_ML_KEM_Q * CP_ML_KEM_Q) -> 22161153 (25 bits)
//
*/

#define CP_ML_KEM_BARRETT_K (13)
// b^(2*k) = 2^26
#define CP_ML_KEM_BARRETT_B_POW_2xK ((Ipp32s)1 << (2 * CP_ML_KEM_BARRETT_K))
// Pre-computed mu = floor(b^(2*k)/n)
#define CP_ML_KEM_BARRETT_MU ((Ipp64s)(CP_ML_KEM_BARRETT_B_POW_2xK / CP_ML_KEM_Q))

IPPCP_INLINE Ipp16s cp_mlkemBarrettReduce(Ipp32s x)
{
    // Map x to the positive values
    x += CP_ML_KEM_Q * CP_ML_KEM_Q;

    // 1. t = floor((mu*x)/2^26)
    Ipp32s t = (Ipp32s)((CP_ML_KEM_BARRETT_MU * (Ipp64s)x) >> (2 * CP_ML_KEM_BARRETT_K));
    // 2. t = floor((mu*x)/2^26) * n
    t = t * CP_ML_KEM_Q;
    // 3. res = x - floor((mu*x)/2^26)*n
    Ipp16s res = (Ipp16s)(x - t);
    // 4. if res >= n then res -= n
    res = (Ipp16s)(res - CP_ML_KEM_Q);
    res = (Ipp16s)(res + ((res >> 15) & CP_ML_KEM_Q));

    return res;
}

#if defined(MLKEM_OPT_C) && !defined(MLKEM_OPT_NTT) && !defined(MLKEM_OPT_AVX2)
/* Portable C versions (ml_kem_c.h), same bits as the scalar ones below; inline like the
 * originals (out of line, the extra calls spill caller values and grow the KPKE frames).
 * Bounds for the int16 add/sub: see the AVX-512 branch below. */
#include "ml_kem_c.h"
IPPCP_INLINE void cp_vecToMont(Ipp16sPoly* vec)
{
    const Ipp16s c = CP_ML_KEM_MONT_R2_MOD_Q, cq = CP_ML_KEM_MONT_R2_QINV16;
    for (int i = 0; i < 256; i++)
        vec->values[i] = cp_mont16(vec->values[i], c, cq);
}
IPPCP_INLINE void cp_mlkemPolyBarrettReduce(Ipp16sPoly* vec)
{
    for (int i = 0; i < 256; i++)
        vec->values[i] = cp_barrett16(vec->values[i]);
}
IPPCP_INLINE void cp_polyAdd(const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h)
{
    for (int i = 0; i < 256; i++)
        h->values[i] = cp_barrett16((Ipp16s)(f->values[i] + g->values[i]));
}
IPPCP_INLINE void cp_polySub(const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h)
{
    for (int i = 0; i < 256; i++)
        h->values[i] = cp_barrett16((Ipp16s)(f->values[i] - g->values[i]));
}
#elif defined(MLKEM_OPT_NTT) || defined(MLKEM_OPT_AVX2)
/* AVX-512 (ml_kem_avx512.h) or AVX2 (ml_kem_avx2.h) versions, same bits as the scalar ones
 * below, defined in ntt.c. Out of line on purpose: inlined, their vector constants spill into
 * the callers' frames and the stack grows.
 * polyAdd/polySub need |f +/- g| < 2^15. Their inputs are canonical [0, q) or a multiplyNTT /
 * invNTT / vecToMont output (|.| <= 2q), so |f +/- g| <= 3q. Never a raw ByteDecode_12 value. */
#define cp_vecToMont              OWNAPI(cp_vecToMont)
IPP_OWN_DECL(void, cp_vecToMont, (Ipp16sPoly * vec))
#define cp_mlkemPolyBarrettReduce OWNAPI(cp_mlkemPolyBarrettReduce)
IPP_OWN_DECL(void, cp_mlkemPolyBarrettReduce, (Ipp16sPoly * vec))
#define cp_polyAdd                OWNAPI(cp_polyAdd)
IPP_OWN_DECL(void, cp_polyAdd, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
#define cp_polySub                OWNAPI(cp_polySub)
IPP_OWN_DECL(void, cp_polySub, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
#else
// Barrett reduction with fixed n = CP_ML_KEM_Q for the whole polynomial
IPPCP_INLINE void cp_mlkemPolyBarrettReduce(Ipp16sPoly* vec)
{
    for (int i = 0; i < 256; i++) {
        vec->values[i] = cp_mlkemBarrettReduce((Ipp32s)vec->values[i]);
    }
}

/*
 * Formula 2.3: Adds/Subtracts polynomials f and g and place the result in h.
 *
 * Input:  f, g - polynomials Z_{q}^{256}.
 * Output: h    - polynomial Z_{q}^{256}.
 *
 * Note: the coefficients of the resulting polynomial are reduced:
 *          h[i] = f[i] +/- g[i] (mod CP_ML_KEM_Q)
 */
IPPCP_INLINE void cp_polyAdd(const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h)
{
    for (Ipp32u i = 0; i < 256; i++) {
        h->values[i] = cp_mlkemBarrettReduce((Ipp32s)(f->values[i] + g->values[i]));
    }
}
IPPCP_INLINE void cp_polySub(const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h)
{
    for (Ipp32u i = 0; i < 256; i++) {
        h->values[i] = cp_mlkemBarrettReduce((Ipp32s)(f->values[i] - g->values[i]));
    }
}
#endif /* #if defined(MLKEM_OPT_C) && !defined(MLKEM_OPT_NTT) && !defined(MLKEM_OPT_AVX2) */
#if defined(MLKEM_OPT_MATVEC)
#if !defined(MLKEM_OPT_NTT) && !defined(MLKEM_OPT_AVX2) && !defined(MLKEM_OPT_C)
#error "MLKEM_OPT_MATVEC needs the AVX-512, AVX2 or C kernels"
#endif
/* out = sum_{j<k} a[j] * b[j] in T_q with one Montgomery reduction per coefficient (ntt.c).
 * Congruent mod q to multiplyNTT + polyAdd and |out| <= q - 1, so the outputs are unchanged.
 * The int32 sums are exact only for |sum| < 2^15 * q = 109,084,672. The worst case is
 * 4 * 2 * 4095 * 3328 = 109,025,280 (0.05% margin), so ALL of these must hold:
 *   - 0 <= a <= 4095: A from SampleNTT, or t straight from ByteDecode_12 (Decaps re-encryption);
 *   - 0 <= b <= q - 1: Barrett-reduce s / y after the NTT. A raw NTT output (up to 8q) breaks
 *     the bound with no visible failure, only a wrong K;
 *   - k <= 4. */
#define cp_basemulAcc OWNAPI(cp_basemulAcc)
IPP_OWN_DECL(void,
             cp_basemulAcc,
             (Ipp16sPoly * out, const Ipp16sPoly* a, const Ipp16sPoly* b, int k))
#endif

//-------------------------------//
// Kernel functions declaration
//-------------------------------//
#define cp_Compress OWNAPI(cp_Compress)
IPP_OWN_DECL(IppStatus, cp_Compress, (Ipp16u * out, const Ipp16s in, const Ipp16u d))
#define cp_Decompress OWNAPI(cp_Decompress)
IPP_OWN_DECL(IppStatus, cp_Decompress, (Ipp16u * out, const Ipp16s in, const Ipp16u d))

#define cp_byteEncode OWNAPI(cp_byteEncode)
IPP_OWN_DECL(IppStatus, cp_byteEncode, (Ipp8u * B, const Ipp16u d, const Ipp16sPoly* pPolyF))
#define cp_byteDecode OWNAPI(cp_byteDecode)
IPP_OWN_DECL(IppStatus,
             cp_byteDecode,
             (Ipp16sPoly * pPolyF, const Ipp16u d, const Ipp8u* B, const int bByteSize))

/* pSeed may be the last 64*eta bytes of pPoly->values (keccak_lanes.c): every kernel reads
 * each seed byte before it overwrites it */
#define cp_samplePolyCBD OWNAPI(cp_samplePolyCBD)
IPP_OWN_DECL(IppStatus, cp_samplePolyCBD, (Ipp16sPoly * pPoly, const Ipp8u* pSeed, const Ipp8u eta))
#if defined(MLKEM_OPT_C)
/* SampleNTT rejection (FIPS 203 Alg 7, lines 5-12) on len bytes (len % 3 == 0) of the SHAKE128
 * stream: appends the 12-bit candidates < q in order to out[ctr..255] and returns the new ctr.
 * The input is public (A comes from rho). */
IPPCP_INLINE int cp_rejUniformC(Ipp16s* out, int ctr, const Ipp8u* buf, int len)
{
    for (int p = 0; p < len && ctr < 256; p += 3) {
        Ipp16u d1 = (Ipp16u)(buf[p] | ((buf[p + 1] & 15) << 8));
        Ipp16u d2 = (Ipp16u)((buf[p + 1] >> 4) | (buf[p + 2] << 4));
        if (d1 < CP_ML_KEM_Q)
            out[ctr++] = (Ipp16s)d1;
        if (d2 < CP_ML_KEM_Q && ctr < 256)
            out[ctr++] = (Ipp16s)d2;
    }
    return ctr;
}
#endif
/* poly-level pack/compress/CBD: AVX-512 (MLKEM_OPT_PACK), AVX2 or portable C (both with
 * MLKEM_OPT_C) */
#if defined(MLKEM_OPT_PACK) || defined(MLKEM_OPT_C)
#define MLKEM_OPT_POLYPACK
#endif
#if defined(MLKEM_OPT_POLYPACK)
/* Compress_d / Decompress_d of a whole polynomial in place (same checks and values as
 * cp_Compress / cp_Decompress on each coefficient) */
#define cp_polyCompress OWNAPI(cp_polyCompress)
IPP_OWN_DECL(IppStatus, cp_polyCompress, (Ipp16sPoly * pPoly, const Ipp16u d))
#define cp_polyDecompress OWNAPI(cp_polyDecompress)
IPP_OWN_DECL(IppStatus, cp_polyDecompress, (Ipp16sPoly * pPoly, const Ipp16u d))
#endif
/* A one-stream hash that rides in a spare lane of the A generation (keccak_lanes.c):
 * out[0..31] <- SHA3-256 (pad 0x06) or SHAKE256 (pad 0x1F, 32-byte output) of in0 || in1.
 * Declared in all builds: cp_KPKE_Encrypt takes a list of them (NULL without the lanes). */
typedef struct {
    const Ipp8u* in0;
    Ipp32u len0;
    const Ipp8u* in1;
    Ipp32u len1;
    Ipp8u* out;
    Ipp8u pad;
} cp_mlkemLaneHash;
#if defined(MLKEM_OPT_KECCAK)
#define CP_MLKEM_PAD_SHA3  (0x06)
#define CP_MLKEM_PAD_SHAKE (0x1F)
#define CP_ML_KEM_K_MAX    (4)

/* matrixA <- A (or A^T) from rho, as cp_matrixAGen, plus nHashes (<= 2) hashes in the same
 * permutations. Takes 1.7 KB of the arena for its state and releases (purges) it. */
/* clang-format off */
#define cp_matrixAGenLanes OWNAPI(cp_matrixAGenLanes)
IPP_OWN_DECL(IppStatus, cp_matrixAGenLanes, (Ipp16sPoly* matrixA, const Ipp8u rho[32], matrixAGenType matrixType,
                                             IppsMLKEMState* mlkemCtx, const cp_mlkemLaneHash* hashes, int nHashes))
/* polys[p] <- SamplePolyCBD_{etas[p]}(PRF(sigma, N0 + p)), then NTT + Barrett if ntt[p] ==
 * nttTransform: cp_polyVecGen / cp_polyGen for nPolys polynomials in one lane pass.
 * Takes 1.7 KB of the arena for the state and releases (purges) it. */
#define cp_polyVecGenLanes OWNAPI(cp_polyVecGenLanes)
IPP_OWN_DECL(IppStatus, cp_polyVecGenLanes, (Ipp16sPoly* const* polys, const Ipp8u* etas,
                                             const nttTransformFlag* ntt, int nPolys,
                                             const Ipp8u sigma[32], Ipp8u N0, IppsMLKEMState* mlkemCtx))
/* both of the above in one pass (KeyGen: A, s and e; Decaps: A^T, y, e1, e2, H(ek), J) */
#define cp_matrixAPolyVecGenLanes OWNAPI(cp_matrixAPolyVecGenLanes)
IPP_OWN_DECL(IppStatus, cp_matrixAPolyVecGenLanes, (Ipp16sPoly* matrixA, const Ipp8u rho[32],
                                                    matrixAGenType matrixType, Ipp16sPoly* const* polys,
                                                    const Ipp8u* etas, const nttTransformFlag* ntt,
                                                    int nPolys, const Ipp8u sigma[32], Ipp8u N0,
                                                    IppsMLKEMState* mlkemCtx,
                                                    const cp_mlkemLaneHash* hashes, int nHashes))
/* clang-format on */
#endif
/* clang-format off */
#define cp_matrixAGen OWNAPI(cp_matrixAGen)
IPP_OWN_DECL(IppStatus, cp_matrixAGen,
            (Ipp16sPoly* matrixA, Ipp8u rho_j_i[34], matrixAGenType matrixType, IppsMLKEMState* mlkemCtx))
/* clang-format on */

#define cp_NTT OWNAPI(cp_NTT)
IPP_OWN_DECL(void, cp_NTT, (Ipp16sPoly * f))
#define cp_inverseNTT OWNAPI(cp_inverseNTT)
IPP_OWN_DECL(void, cp_inverseNTT, (Ipp16sPoly * f))

#define cp_multiplyNTT OWNAPI(cp_multiplyNTT)
IPP_OWN_DECL(void, cp_multiplyNTT, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))

#if !defined(MLKEM_OPT_KECCAK) /* else keccak_lanes.c generates the PRF polynomials */
#define cp_polyGen OWNAPI(cp_polyGen)
/* clang-format off */
IPP_OWN_DECL(IppStatus, cp_polyGen, (Ipp16sPoly* pOutPoly,
                                     Ipp8u inr_N[CP_RAND_DATA_BYTES + 1],
                                     Ipp8u* N,
                                     const Ipp8u eta,
                                     IppsMLKEMState* mlkemCtx,
                                     nttTransformFlag transformFlag))
/* clang-format on */

#define cp_polyVecGen OWNAPI(cp_polyVecGen)
/* clang-format off */
IPP_OWN_DECL(IppStatus, cp_polyVecGen, (Ipp16sPoly* pOutPolyVec,
                                        Ipp8u inr_N[CP_RAND_DATA_BYTES + 1],
                                        Ipp8u* N,
                                        const Ipp8u eta,
                                        IppsMLKEMState* mlkemCtx,
                                        nttTransformFlag transformFlag))
/* clang-format on */
#endif

//------------------------------------------//
// Level 1(internal) and 2(K-PKE) functions
//------------------------------------------//

#define cp_MLKEMdecaps_internal OWNAPI(cp_MLKEMdecaps_internal)
/* clang-format off */
IPP_OWN_DECL(IppStatus, cp_MLKEMdecaps_internal,
            (Ipp8u K[32], const Ipp8u* ciphertext, const Ipp8u* inpDecKey, IppsMLKEMState* mlkemCtx))
#define cp_MLKEMEncapsKeyCheck OWNAPI(cp_MLKEMEncapsKeyCheck)
IPP_OWN_DECL(IppStatus, cp_MLKEMEncapsKeyCheck,
            (const Ipp8u* inpEncKey, IppsMLKEMState* mlkemCtx))
#define cp_MLKEMencaps_internal OWNAPI(cp_MLKEMencaps_internal)
IPP_OWN_DECL(IppStatus, cp_MLKEMencaps_internal, (Ipp8u K[32],
                                                  Ipp8u* ciphertext,
                                                  const Ipp8u* inpEncKey,
                                                  const Ipp8u m[32],
                                                  IppsMLKEMState* mlkemCtx))
#define cp_MLKEMkeyGen_internal OWNAPI(cp_MLKEMkeyGen_internal)
IPP_OWN_DECL(IppStatus, cp_MLKEMkeyGen_internal, (Ipp8u * outEncKey,
                                                  Ipp8u* outDecKey,
                                                  const Ipp8u d_k[33],
                                                  const Ipp8u z[32],
                                                  IppsMLKEMState* mlkemCtx))

#define cp_KPKE_Encrypt OWNAPI(cp_KPKE_Encrypt)
/* laneHashes (lane builds only, else NULL / 0): the PRF pass also generates A^T from ekPKE's
 * rho and these hashes (Decaps: H(ek) and J) */
IPP_OWN_DECL(IppStatus, cp_KPKE_Encrypt, (Ipp8u * ciphertext,
                                          const Ipp8u* inpEncKey,
                                          const Ipp8u m[32],
                                          Ipp8u r_N[33],
                                          IppsMLKEMState* mlkemCtx,
                                          const cp_mlkemLaneHash* laneHashes,
                                          int nLaneHashes))
#define cp_KPKE_Decrypt OWNAPI(cp_KPKE_Decrypt)
IPP_OWN_DECL(IppStatus, cp_KPKE_Decrypt,
            (Ipp8u * message, const Ipp8u* pPKE_DecKey, const Ipp8u* ciphertext, IppsMLKEMState* mlkemCtx))
#define cp_KPKE_KeyGen OWNAPI(cp_KPKE_KeyGen)
IPP_OWN_DECL(IppStatus, cp_KPKE_KeyGen,
            (Ipp8u * outEncKey, Ipp8u* outDecKey, const Ipp8u d_k[33], IppsMLKEMState* mlkemCtx))
/* clang-format on */

#endif // #ifndef _IPPCP_ML_KEM_H_
