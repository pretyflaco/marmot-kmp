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
package com.vitorpamplona.marmot.appComponents.accountIdentityProof

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * `app-components/account-identity-proof-v3.md`, "Test vectors", Fixture 1, end to end: the kind 490
 * event id, the 109-byte TBS, the 3,836-byte payload (classical proof || pq_pubkey || pq_signature)
 * and its validation, then every negative case of "Validation" over that payload.
 */
class AccountIdentityProofV3Fixture1Test {
    private val signer = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9".hexToByteArray()
    private val createdAt = 1796000000L
    private val leafKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToByteArray()
    private val classical =
        (
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9000000006b0cc900" +
                "1b95e1561b54e222fd765bfea5ee18857f817d073a0562b8de0aca13acb60c1fa6939b5cac14016148e894e9c7cebdb7cef8968544464296f1eb336dcaee5314"
        ).hexToByteArray()
    private val pq = MlDsa44.keyPairFromSeed("0000000000000000000000000000000000000000000000000000000000000001".hexToByteArray())
    private val suite = MlsCiphersuite.DEFAULT

    private fun tbs() = AccountIdentityProofV3.tbs(signer, createdAt, suite, leafKey, sha256(pq.publicKey))

    private fun payload(
        pqSignature: ByteArray = MlDsa44.sign(pq.privateKey, tbs(), AccountIdentityProofV3.CONTEXT, deterministic = true),
        pqPubKey: ByteArray = pq.publicKey,
        classicalProof: ByteArray = classical,
    ) = classicalProof + pqPubKey + pqSignature

    @Test
    fun `fixture 1 reproduces the event id and the TBS and the payload`() {
        assertEquals("40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee", sha256(pq.publicKey).toHexKey())
        assertEquals(
            "209e3a3219fe0bf441f32e636a8abe454c06f92e62c28807fd51243d31c66861",
            AccountIdentityProofV3.proofEventId(signer.toHexKey(), createdAt, suite, leafKey, pq.publicKey).toHexKey(),
        )
        assertEquals(109, tbs().size)
        assertEquals("db7c622f615d13fd350c01e50261750206d97e88a6b163c9046f8f048b5efa2b", sha256(tbs()).toHexKey())
        val bytes = payload()
        assertEquals(AccountIdentityProofV3.SIZE, bytes.size)
        assertEquals("b2f23227816a8118687809f4d66e4568bdd3427f160f2ba20b0e90bf27c6bfd7", sha256(bytes).toHexKey())
        assertEquals(AccountIdentityProofV3.Result.VALID, AccountIdentityProofV3.validate(bytes, signer, leafKey, suite))
        assertContentEquals(pq.publicKey, AccountIdentityProofV3.pqPubKeyOf(bytes))
    }

    @Test
    fun `a hedged signature over the same TBS validates too`() {
        val hedged = MlDsa44.sign(pq.privateKey, tbs(), AccountIdentityProofV3.CONTEXT)
        assertEquals(AccountIdentityProofV3.Result.VALID, AccountIdentityProofV3.validate(payload(hedged), signer, leafKey, suite))
    }

    @Test
    fun `every negative case is refused`() {
        val good = payload()
        val v = { data: ByteArray?, identity: ByteArray, key: ByteArray -> AccountIdentityProofV3.validate(data, identity, key, suite) }
        assertEquals(AccountIdentityProofV3.Result.MISSING, v(null, signer, leafKey))
        // Rule 1: exact length.
        assertEquals(AccountIdentityProofV3.Result.MALFORMED, v(good.copyOf(good.size - 1), signer, leafKey))
        assertEquals(AccountIdentityProofV3.Result.MALFORMED, v(good + byteArrayOf(0), signer, leafKey))
        // Rule 3: created_at 0 and past 2^53 - 1.
        val zeroTime = good.copyOf().also { for (i in 32 until 40) it[i] = 0 }
        assertEquals(AccountIdentityProofV3.Result.MALFORMED, v(zeroTime, signer, leafKey))
        val farTime = good.copyOf().also { it[33] = 0x20 }
        assertEquals(AccountIdentityProofV3.Result.MALFORMED, v(farTime, signer, leafKey))
        // Rule 4: the credential names another account.
        val other = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".hexToByteArray()
        assertEquals(AccountIdentityProofV3.Result.CREDENTIAL_IDENTITY_MISMATCH, v(good, other, leafKey))
        // A credential that is no secp256k1 x coordinate.
        assertEquals(AccountIdentityProofV3.Result.CREDENTIAL_IDENTITY_MISMATCH, v(good, ByteArray(32) { 0xff.toByte() }, leafKey))
        // The proof bound to another leaf key.
        val otherLeaf = leafKey.copyOf().also { it[31] = 0x20 }
        assertEquals(AccountIdentityProofV3.Result.BAD_CLASSICAL_SIGNATURE, v(good, signer, otherLeaf))
        // A small-order Ed25519 leaf key (the identity point).
        val identityPoint = ByteArray(32).also { it[0] = 1 }
        assertEquals(AccountIdentityProofV3.Result.INVALID_LEAF_KEY, v(good, signer, identityPoint))
        // Rule 5: a flipped bit in the BIP-340 signature.
        val badSchnorr = good.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() }
        assertEquals(AccountIdentityProofV3.Result.BAD_CLASSICAL_SIGNATURE, v(badSchnorr, signer, leafKey))
        // Another pq_pubkey changes pq_pubkey_hash, which the classical signature covers.
        val otherPq = MlDsa44.keyPairFromSeed(ByteArray(32) { 2 })
        assertEquals(AccountIdentityProofV3.Result.BAD_CLASSICAL_SIGNATURE, v(payload(pqPubKey = otherPq.publicKey), signer, leafKey))
        // Rule 6: a flipped bit in the ML-DSA-44 signature, the wrong context, an empty context.
        val badPq = good.copyOf().also { it[104 + 1312 + 7] = (it[104 + 1312 + 7].toInt() xor 1).toByte() }
        assertEquals(AccountIdentityProofV3.Result.BAD_PQ_SIGNATURE, v(badPq, signer, leafKey))
        val v2Context = MlDsa44.sign(pq.privateKey, tbs(), "marmot.account-identity-proof.v2".encodeToByteArray(), deterministic = true)
        assertEquals(AccountIdentityProofV3.Result.BAD_PQ_SIGNATURE, v(payload(v2Context), signer, leafKey))
        val noContext = MlDsa44.sign(pq.privateKey, tbs(), ByteArray(0), deterministic = true)
        assertEquals(AccountIdentityProofV3.Result.BAD_PQ_SIGNATURE, v(payload(noContext), signer, leafKey))
        // A signature by another ML-DSA key over the right TBS.
        val foreign = MlDsa44.sign(otherPq.privateKey, tbs(), AccountIdentityProofV3.CONTEXT, deterministic = true)
        assertEquals(AccountIdentityProofV3.Result.BAD_PQ_SIGNATURE, v(payload(foreign), signer, leafKey))
        assertNull(AccountIdentityProofV3.decodeOrNull(good.copyOf(100)))
    }
}
