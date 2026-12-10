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
 * Portable C ByteEncode_d / ByteDecode_d, Compress_d / Decompress_d and SamplePolyCBD_eta,
 * same bits as the scalar code in kernels.c, word at a time instead of bit at a time.
 * Loops and branches depend only on d / eta (public); no table lookups.
 */
#ifndef PACK_C_H
#define PACK_C_H

/* B[0..32d) <- low d bits of p[0..255], LSB first */
IPPCP_INLINE void cp_byteEncodeC(Ipp8u* B, int d, const Ipp16s* p)
{
    const Ipp32u mask = (1u << d) - 1;
    Ipp64u bitBuffer  = 0;
    int nbits         = 0;
    for (int i = 0; i < 256; i++) {
        bitBuffer |= (Ipp64u)((Ipp32u)(Ipp16u)p[i] & mask) << nbits;
        nbits += d;
        while (nbits >= 8) {
            *B++ = (Ipp8u)bitBuffer;
            bitBuffer >>= 8;
            nbits -= 8;
        }
    }
}

/* p[0..255] <- d-bit fields of B[0..32d) */
IPPCP_INLINE void cp_byteDecodeC(Ipp16s* p, int d, const Ipp8u* B)
{
    const Ipp32u mask = (1u << d) - 1;
    Ipp64u bitBuffer  = 0;
    int nbits         = 0;
    for (int i = 0; i < 256; i++) {
        while (nbits < d) {
            bitBuffer |= (Ipp64u)(*B++) << nbits;
            nbits += 8;
        }
        p[i] = (Ipp16s)(bitBuffer & mask);
        bitBuffer >>= d;
        nbits -= d;
    }
}

/* in place; same formula as cp_Compress (multiply-shift per d), d in {1, 4, 5, 10, 11} */
IPPCP_INLINE void cp_compressC(Ipp16s* p, int d)
{
    Ipp64u add, mul;
    int shift;
    switch (d) {
    case 1:
    case 4:
        add   = 1665;
        mul   = 80635;
        shift = 28;
        break;
    case 5:
        add   = 1664;
        mul   = 40318;
        shift = 27;
        break;
    case 10:
        add   = 1665;
        mul   = 1290167;
        shift = 32;
        break;
    default:
        add   = 1664;
        mul   = 645084;
        shift = 31;
        break; /* 11 */
    }
    const Ipp32u mask = (1u << d) - 1;
    for (int i = 0; i < 256; i++) {
        Ipp16s u = p[i];
        u        = (Ipp16s)(u + ((u >> 15) & CP_ML_KEM_Q));
        Ipp64u x = (((Ipp64u)(Ipp16u)u << d) + add) * mul >> shift;
        p[i]     = (Ipp16s)(x & mask);
    }
}

/* in place, input in [0, 2^d): (u*q + 2^(d-1)) >> d as cp_Decompress */
IPPCP_INLINE void cp_decompressC(Ipp16s* p, int d)
{
    for (int i = 0; i < 256; i++)
        p[i] = (Ipp16s)(((Ipp32u)(Ipp16u)p[i] * CP_ML_KEM_Q + (1u << (d - 1))) >> d);
}

/* SamplePolyCBD_eta, eta in {2, 3}, output in [0, q) as the scalar (Barrett) */
IPPCP_INLINE void cp_cbdC(Ipp16s* p, const Ipp8u* s, int eta)
{
    if (eta == 2) {
        /* 4 bytes -> 8 coefficients: 2-bit fields hold x0+x1 and y0+y1 */
        for (int i = 0; i < 256; i += 8, s += 4) {
            Ipp32u t = (Ipp32u)s[0] | (Ipp32u)s[1] << 8 | (Ipp32u)s[2] << 16 | (Ipp32u)s[3] << 24;
            Ipp32u c = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
            for (int j = 0; j < 8; j++) {
                Ipp16s r =
                    (Ipp16s)((Ipp16s)((c >> (4 * j)) & 3) - (Ipp16s)((c >> (4 * j + 2)) & 3));
                p[i + j] = (Ipp16s)(r + ((r >> 15) & CP_ML_KEM_Q));
            }
        }
    } else {
        /* 3 bytes -> 4 coefficients: 3-bit fields hold x0+x1+x2 and y0+y1+y2 */
        for (int i = 0; i < 256; i += 4, s += 3) {
            Ipp32u t = (Ipp32u)s[0] | (Ipp32u)s[1] << 8 | (Ipp32u)s[2] << 16;
            Ipp32u c = (t & 0x249249u) + ((t >> 1) & 0x249249u) + ((t >> 2) & 0x249249u);
            for (int j = 0; j < 4; j++) {
                Ipp16s r =
                    (Ipp16s)((Ipp16s)((c >> (6 * j)) & 7) - (Ipp16s)((c >> (6 * j + 3)) & 7));
                p[i + j] = (Ipp16s)(r + ((r >> 15) & CP_ML_KEM_Q));
            }
        }
    }
}

#endif
