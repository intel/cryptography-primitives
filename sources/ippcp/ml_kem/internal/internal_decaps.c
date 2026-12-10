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

//-------------------------------//
//      Level 1 functions
//-------------------------------//

#include "owncp.h"
#include "owndefs.h"
#include "ippcpdefs.h"
#include "hash/pcphashmethod_rmf.h"
#include "stateless_pqc/ml_kem_internal/ml_kem.h"

/*
 * Uses the decapsulation key to produce a shared secret key from a ciphertext.
 *
 *      K          - output pointer to the generated shared secret key K of size 32 bytes
 *      ciphertext - input pointer to the ciphertext of size 32*(d_{u}*k + d_{v})) bytes
 *      inpDecKey  - input pointer to the decapsulation key (private key) of size 768*k + 96 bytes
 *      mlkemCtx   - input pointer to ML KEM context
 */
/* clang-format off */
IPP_OWN_DEFN(IppStatus, cp_MLKEMdecaps_internal, (Ipp8u K[CP_SHARED_SECRET_BYTES],
                                                  const Ipp8u* ciphertext,
                                                  const Ipp8u* inpDecKey,
                                                  IppsMLKEMState* mlkemCtx))
/* clang-format on */
{
    const Ipp8u k             = mlkemCtx->params.k;
    _cpMLKEMStorage* pStorage = &mlkemCtx->storage;

    int ciphertext_size = 0;
    switch (k) {
    case 2:  //IPPCP_ML_KEM_512
        ciphertext_size = 768;
        break;
    case 3:  // IPPCP_ML_KEM_768
        ciphertext_size = 1088;
        break;
    case 4:  // IPPCP_ML_KEM_1024
        ciphertext_size = 1568;
        break;
    default: // Invalid k value
        return ippStsBadArgErr;
    }

    IppStatus sts        = ippStsNoErr;
    IppStatus decryptSts = ippStsNoErr;

    /* Sensitive stack buffers */
    Ipp8u message[32];
    Ipp8u K1_r_N[CP_SHARED_SECRET_BYTES + 32 + 1];
    Ipp8u K2[CP_SHARED_SECRET_BYTES];

    /* 1: dkPKE <- dk[0 : 384*k] */
    const Ipp8u* pPKE_DecKey = inpDecKey;
    /* 2: ekPKE <- dk[384*k : 768*k+32] */
    const Ipp8u* pPKE_EncKey = inpDecKey + 384 * k;
    /* 3: h <- dk[768*k+32 : 768*k+64] */
    const Ipp8u* h = inpDecKey + 768 * k + 32;
    /* 4: z <- dk[768*k+64 : 768*k+96] */
    const Ipp8u* z = inpDecKey + 768 * k + 64;

#if defined(MLKEM_OPT_DREORDER)
    /* Decrypt and G first, so that H(ek) (hash check), J (step 7) and the re-encryption's
     * A^T, y, e1, e2 (step 8) all run in one lane pass, bounded by the 9-block H(ek) and J
     * chains. The hash check is done after it, before K is written. */
    Ipp8u hEk[32]; /* H(ek): public */
#else
    /* Perform decapsulation pre-checks
    Section 7.3, decapsulation input check, step 3 (hash check) */
#if defined(MLKEM_OPT_KECCAK)
    /* H(ek) (hash check) and K`` <- J(z||c) (step 7) ride in spare lanes of the A^T
     * generation for the re-encryption (step 8) */
    {
        const cp_mlkemLaneHash lh[2] = {
            {pPKE_EncKey, (Ipp32u)(384 * k + 32),       NULL,                       0, message,  CP_MLKEM_PAD_SHA3},
            {          z,                     32, ciphertext, (Ipp32u)ciphertext_size,      K2, CP_MLKEM_PAD_SHAKE},
        };
        sts = cp_matrixAGenLanes((Ipp16sPoly*)mlkemCtx->pA,
                                 pPKE_EncKey + 384 * k,
                                 matrixATransposed,
                                 mlkemCtx,
                                 lh,
                                 2);
        if (sts != ippStsNoErr)
            goto exit;
    }
#else
    sts = ippsHashMessage_rmf(pPKE_EncKey, 384 * k + 32, message, ippsHashMethod_SHA3_256());
    if (sts != ippStsNoErr)
        goto exit;
#endif
    if (!cpIsEquBlock_ct(message, h, 32)) {
        sts = ippStsBadArgErr;
        goto exit;
    }
#endif /* #if defined(MLKEM_OPT_DREORDER) */

    /* 5: m` <- K-PKE.Decrypt(dkPKE, c) */
    decryptSts = cp_KPKE_Decrypt(message, pPKE_DecKey, ciphertext, mlkemCtx);

    /* 6: (K`, r`) <- G(m`||h) */
    Ipp8u* K1  = K1_r_N;
    Ipp8u* r_N = K1_r_N + 32;

    /* m`||h */
    CopyBlock(message, K1_r_N, 32);
    CopyBlock(h, K1_r_N + 32, 32);
    /* G(m`||h) */
    sts = ippsHashMessage_rmf(K1_r_N, 64, K1_r_N, ippsHashMethod_SHA3_512());
    if (sts != ippStsNoErr)
        goto exit;

#if !defined(MLKEM_OPT_KECCAK) /* else J(z||c) runs in a lane pass */
    /* 7: K`` <- J(z||c) */
    IppsHashMethod hash_method_struct;
    sts = ippsHashMethodSet_SHAKE256(&hash_method_struct, CP_SHARED_SECRET_BYTES * 8);
    if (sts != ippStsNoErr)
        goto exit;
    const IppsHashMethod* hash_method = &hash_method_struct;

    int hash_size = 0;
    sts           = ippsHashGetSizeOptimal_rmf(&hash_size, hash_method);
    if (sts != ippStsNoErr)
        goto exit;

    IppsHashState_rmf* hash_state =
        (IppsHashState_rmf*)cp_mlStorageAllocate(pStorage, hash_size + CP_ML_KEM_ALIGNMENT);
    if (hash_state == NULL) {
        sts = ippStsMemAllocErr;
        goto exit;
    }
    hash_state = IPP_ALIGNED_PTR(hash_state, CP_ML_KEM_ALIGNMENT);

    sts = ippsHashInit_rmf(hash_state, hash_method);
    if (sts != ippStsNoErr)
        goto exit;
    sts = ippsHashUpdate_rmf(z, 32, hash_state);
    if (sts != ippStsNoErr)
        goto exit;
    sts = ippsHashUpdate_rmf(ciphertext, ciphertext_size, hash_state);
    if (sts != ippStsNoErr)
        goto exit;
    sts = ippsHashFinal_rmf(K2, hash_state);
    if (sts != ippStsNoErr)
        goto exit;
#endif

    /* 8: c` <- K-PKE.Encrypt(ekPKE, m`, r`) */
    Ipp8u* ciphertext1 = cp_mlStorageAllocate(pStorage, ciphertext_size + CP_ML_KEM_ALIGNMENT);
    if (ciphertext1 == NULL) {
        sts = ippStsMemAllocErr;
        goto exit;
    }
    ciphertext1 = IPP_ALIGNED_PTR(ciphertext1, CP_ML_KEM_ALIGNMENT);
#if defined(MLKEM_OPT_DREORDER)
    {
        const cp_mlkemLaneHash lh[2] = {
            {pPKE_EncKey, (Ipp32u)(384 * k + 32),       NULL,                       0, hEk,  CP_MLKEM_PAD_SHA3},
            {          z,                     32, ciphertext, (Ipp32u)ciphertext_size,  K2, CP_MLKEM_PAD_SHAKE},
        };
        sts = cp_KPKE_Encrypt(ciphertext1, pPKE_EncKey, message, r_N, mlkemCtx, lh, 2);
        if (sts != ippStsNoErr)
            goto exit;
    }
    if (!cpIsEquBlock_ct(hEk, h, 32)) {
        sts = ippStsBadArgErr;
        goto exit;
    }
#else
    sts = cp_KPKE_Encrypt(ciphertext1, pPKE_EncKey, message, r_N, mlkemCtx, NULL, 0);
    if (sts != ippStsNoErr)
        goto exit;
#endif

    /* 9-10: if c != c` then K` <- K`` */
    BNU_CHUNK_T is_equal = cpIsEquBlock_ct(ciphertext, ciphertext1, ciphertext_size);
    /* is_equal is 0 or all ones; read it through a volatile so the compiler cannot turn the
     * masked copy into a branch on c == c' */
    volatile BNU_CHUNK_T is_equal_v = is_equal;
    is_equal                        = is_equal_v;
    MASKED_COPY_BNU(K, (Ipp8u)is_equal, K1, K2, CP_SHARED_SECRET_BYTES);

exit:
    /* Release all locally used storage and purge stack */
    sts |= cp_mlStorageReleaseAll(pStorage);
    PurgeBlock(message, sizeof(message));
    PurgeBlock(K1_r_N, sizeof(K1_r_N));
    PurgeBlock(K2, sizeof(K2));

    return sts | decryptSts;
}
