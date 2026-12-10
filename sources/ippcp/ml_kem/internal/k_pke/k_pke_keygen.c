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
/*
 * Level 2(K-PKE) function cp_KPKE_KeyGen
 */

#include "owncp.h"
#include "owndefs.h"
#include "ippcpdefs.h"
#include "stateless_pqc/ml_kem_internal/ml_kem.h"
#include "hash/pcphash_rmf.h"

/*
 * Uses randomness to generate an encryption key and a corresponding decryption key.
 *      outEncKey  - output pointer to the encryption key of size 384*k + 32 bytes
 *      outDecKey  - output pointer to the decryption key of size 384*k
 *      d_k        - input parameter with the generated randomness of size 32 bytes + 1 byte for k
 *      mlkemCtx   - input pointer to the ML KEM context
 */
/* clang-format off */
IPP_OWN_DEFN(IppStatus, cp_KPKE_KeyGen, (Ipp8u* outEncKey,
                                         Ipp8u* outDecKey,
                                         const Ipp8u d_k[33],
                                         IppsMLKEMState* mlkemCtx))
/* clang-format on */
{
    IppStatus sts             = ippStsNoErr;
    const Ipp8u k             = mlkemCtx->params.k;
    const Ipp8u eta1          = mlkemCtx->params.eta1;
    _cpMLKEMStorage* pStorage = &mlkemCtx->storage;

#if defined(MLKEM_OPT_KECCAK)
    /* (rho, sigma) <- G(d||k), then A, s and e in one lane pass */
    Ipp8u rho_sigma_N[65];
    Ipp8u* pRho     = rho_sigma_N;
    Ipp8u* pSigma_N = rho_sigma_N + 32;

    CP_ML_ALLOCATE_ALIGNED_POLYVEC(vectorS, k, pStorage)
    CP_ML_ALLOCATE_ALIGNED_POLYVEC(vectorE, k, pStorage)

    sts = ippsHashMessage_rmf(d_k, 33, rho_sigma_N, ippsHashMethod_SHA3_512());
    if (sts != ippStsNoErr)
        goto exit;

    Ipp16sPoly* matrixA = (Ipp16sPoly*)(mlkemCtx->pA);

    /* A, s and e (both NTT) in one lane pass, before t takes the arena (the pass borrows
     * 1.7 KB of it) */
    {
        Ipp16sPoly* prfPoly[2 * CP_ML_KEM_K_MAX];
        Ipp8u prfEta[2 * CP_ML_KEM_K_MAX];
        nttTransformFlag prfNtt[2 * CP_ML_KEM_K_MAX];
        for (Ipp8u i = 0; i < k; i++) {
            prfPoly[i]     = &vectorS[i];
            prfPoly[k + i] = &vectorE[i];
            prfEta[i] = prfEta[k + i] = eta1;
            prfNtt[i] = prfNtt[k + i] = nttTransform;
        }
        sts = cp_matrixAPolyVecGenLanes(matrixA,
                                        pRho,
                                        matrixAOrigin,
                                        prfPoly,
                                        prfEta,
                                        prfNtt,
                                        2 * k,
                                        pSigma_N,
                                        0,
                                        mlkemCtx,
                                        NULL,
                                        0);
        if (sts != ippStsNoErr)
            goto exit;
    }
    /* sigma is on the stack from here: allocation failures go to exit to wipe it */
    IppPoly* t =
        (IppPoly*)cp_mlStorageAllocate(pStorage, (Ipp32s)(k * sizeof(IppPoly) + CP_ML_ALIGNMENT));
    if (t == NULL) {
        sts = ippStsMemAllocErr;
        goto exit;
    }
    t = IPP_ALIGNED_PTR(t, CP_ML_ALIGNMENT);
#else
    /* Allocate memory for temporary objects */
    CP_ML_ALLOCATE_ALIGNED_POLYVEC(vectorS, k, pStorage)
    CP_ML_ALLOCATE_ALIGNED_POLYVEC(vectorE, k, pStorage)
    CP_ML_ALLOCATE_ALIGNED_POLYVEC(t, k, pStorage)

    /* (rho,sigma) <- G(d||k) */
    // stores 32 bytes of rho, 32 bytes of sigma and 1 byte of N
    Ipp8u rho_sigma_N[65];
    Ipp8u* pRho     = rho_sigma_N;
    Ipp8u* pSigma_N = rho_sigma_N + 32;

    sts = ippsHashMessage_rmf(d_k, 33, rho_sigma_N, ippsHashMethod_SHA3_512());
    if (sts != ippStsNoErr)
        goto exit;

    // N is iterated in the range [0, 7)
    Ipp8u N = 0;

    /* Generate matrix A */
    Ipp8u rho_j_i[34];
    CopyBlock(pRho, rho_j_i, 32);
    Ipp16sPoly* matrixA = (Ipp16sPoly*)(mlkemCtx->pA); // vectors accessing pointer

    sts = cp_matrixAGen(matrixA, rho_j_i, matrixAOrigin, mlkemCtx);
    if (sts != ippStsNoErr)
        goto exit;
#endif

    /* Generate vector s and write to output */
#if !defined(MLKEM_OPT_KECCAK)
    sts = cp_polyVecGen(vectorS, pSigma_N, &N, eta1, mlkemCtx, nttTransform);
    if (sts != ippStsNoErr)
        goto exit;
#endif
    for (Ipp8u i = 0; i < k; i++) {
        sts = cp_byteEncode(outDecKey + i * 384, 12, &vectorS[i]);
        if (sts != ippStsNoErr)
            goto exit;
    }

#if !defined(MLKEM_OPT_KECCAK)
    /* Generate vector e */
    sts = cp_polyVecGen(vectorE, pSigma_N, &N, eta1, mlkemCtx, nttTransform);
    if (sts != ippStsNoErr)
        goto exit;
#endif

    /* t` = A` * s` + e` */
    IppPoly* tmpPoly =
        (IppPoly*)cp_mlStorageAllocate(pStorage, (Ipp32s)(sizeof(IppPoly) + CP_ML_ALIGNMENT));
    if (tmpPoly == NULL) {
        sts = ippStsMemAllocErr;
        goto exit;
    }
    tmpPoly = IPP_ALIGNED_PTR(tmpPoly, CP_ML_ALIGNMENT);
    for (Ipp8u i = 0; i < k; i++) {
#if defined(MLKEM_OPT_MATVEC) /* A in [0, q), s Barrett-reduced: see cp_basemulAcc */
        cp_basemulAcc(&t[i], CP_MATRIX_A_GET_I_J(matrixA, i, 0), vectorS, k);
#else
        cp_multiplyNTT(CP_MATRIX_A_GET_I_J(matrixA, i, 0), &vectorS[0], &t[i]);

        for (Ipp8u j = 1; j < k; j++) {
            cp_multiplyNTT(CP_MATRIX_A_GET_I_J(matrixA, i, j), &vectorS[j], tmpPoly);
            cp_polyAdd(tmpPoly, &t[i], &t[i]);
        }
#endif
        cp_vecToMont(&t[i]);
        cp_polyAdd(&vectorE[i], &t[i], &t[i]);
    }
    CP_ML_RELEASE_ALIGNED_POLY(pStorage, sts) // Ipp16sPoly tmpPoly

    for (Ipp8u i = 0; i < k; i++) {
        sts = cp_byteEncode(outEncKey + i * 384, 12, &t[i]);
        if (sts != ippStsNoErr)
            goto exit;
    }
    CopyBlock(pRho, outEncKey + 384 * k, 32);

exit:
    /* Release all locally used storage and purge stack */
    sts |= cp_mlStorageReleaseAll(pStorage);
    PurgeBlock(rho_sigma_N, sizeof(rho_sigma_N));

    return sts;
}
