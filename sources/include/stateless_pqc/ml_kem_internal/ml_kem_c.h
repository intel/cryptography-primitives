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
 * ML-KEM portable C kernels (no intrinsics), same bits as the scalar library code
 * (same proofs as ml_kem_avx512.h). Written with 16-bit high products so the compiler can
 * vectorize the loops. Callers keep the int16 sums exact (bounds in ml_kem.h and ntt.c).
 */
#ifndef ML_KEM_C_H
#define ML_KEM_C_H

IPPCP_INLINE Ipp16s cp_mont16(Ipp16s a, Ipp16s b, Ipp16s bq)
{
    Ipp16s hi = (Ipp16s)(((Ipp32s)a * b) >> 16);
    Ipp16s m  = (Ipp16s)((Ipp32s)a * bq);
    return (Ipp16s)(hi - (Ipp16s)(((Ipp32s)m * CP_ML_KEM_Q) >> 16));
}

/* t = floor(x * 20159 / 2^26), r = x - t*q in [0, 2q), one conditional subtraction */
IPPCP_INLINE Ipp16s cp_barrett16(Ipp16s x)
{
    Ipp16s t = (Ipp16s)((((Ipp32s)x * 20159) >> 16) >> 10);
    Ipp16s r = (Ipp16s)(x - t * CP_ML_KEM_Q);
    r        = (Ipp16s)(r - CP_ML_KEM_Q);
    return (Ipp16s)(r + ((r >> 15) & CP_ML_KEM_Q));
}

#endif
