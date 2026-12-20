/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The ML-DSA-44 half of `app-components/account-identity-proof-v3.md` (`0x8011`), "Test vectors",
 * Fixture 1: the fixture seed derives the fixture key, and deterministic pure FIPS 204 signing of
 * the fixture TBS under the proof's context gives the fixture signature. This pins the primitive
 * to MDK's; `AccountIdentityProofV3Fixture1Test` checks the whole component.
 */
class AccountIdentityProofV3FixtureTest {
    private val context = "marmot.account-identity-proof.v3".encodeToByteArray()
    private val tbs = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9000000006b0cc9000001080720000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee".hexToByteArray()

    @Test
    fun `the fixture seed derives the fixture key and signature`() {
        val pair = MlDsa44.keyPairFromSeed("0000000000000000000000000000000000000000000000000000000000000001".hexToByteArray())
        assertEquals("40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee", sha256(pair.publicKey).toHexKey())
        assertEquals("db7c622f615d13fd350c01e50261750206d97e88a6b163c9046f8f048b5efa2b", sha256(tbs).toHexKey())

        val signature = MlDsa44.sign(pair.privateKey, tbs, context, deterministic = true)
        assertEquals("b9ddd130f2fba496aa518c4ee4cefe46938537d7941a36cddbed0d1d279c17bf", sha256(signature).toHexKey())
        assertTrue(MlDsa44.verify(pair.publicKey, tbs, signature, context))
        // The context is bound: the same signature under another context, or none, fails.
        assertFalse(MlDsa44.verify(pair.publicKey, tbs, signature, ByteArray(0)))
        assertFalse(MlDsa44.verify(pair.publicKey, tbs, signature, "marmot.account-identity-proof.v2".encodeToByteArray()))
    }
}
