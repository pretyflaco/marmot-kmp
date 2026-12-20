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
package com.vitorpamplona.marmot.mip02Welcome

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeLocator
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.HpkeCiphertext
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.EncryptedGroupSecrets
import com.vitorpamplona.mls.messages.Welcome
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** `transports/nostr.md`, "Post-quantum Welcome outer envelope". */
class MarmotPqWelcomeV1Test {
    private val recipient = ByteArray(32) { 0x22 }
    private val keyPackageRef = ByteArray(48) { 0x33 }

    @Test
    fun `the spec's framing and payload and derivation vector`() {
        val wrapPk = ByteArray(1216) { 0x01 }
        assertEquals("5190abd8de618d6e6a84b1b94fb9db5119e3d5e78a3a9aff47f0b6c420809933", sha256(wrapPk).toHexKey())
        assertEquals("f8300e97ac14843c50965f2334e0ef11e743565f780386a69b7cff9fa7886888", sha256(keyPackageRef).toHexKey())

        val info = MarmotPqWelcomeV1.hpkeInfo(MarmotPqWelcomeV1.DELIVERY_PUBLISHED, recipient, wrapPk, keyPackageRef)
        assertEquals(120, info.size)
        assertEquals("edef5fd120c5ff5e50c6e39cf576430ddfd522841ebfc3526c0b521db52d9810", sha256(info).toHexKey())

        val payload = MarmotPqWelcomeV1.encodePayload("00010003abcd".hexToByteArray(), null)
        assertEquals("0600010003abcd00", payload.toHexKey())

        val plain = MarmotPqWelcomeV1.pad(payload)
        assertEquals(36, plain.size)
        assertEquals("956a8fbfd5446c460eec3d98e68a07aae1e508fafae411dbd3f1163aeb0d7cbc", sha256(plain).toHexKey())

        // The 3-byte header, on a real seal to the same synthetic key.
        val sealed = MarmotPqWelcomeV1.seal(recipient, NostrWelcomeWrapKeyV1(0x647a, wrapPk), keyPackageRef, welcomeBytes(keyPackageRef))
        assertEquals("01647a", sealed.copyOfRange(0, 3).toHexKey())
    }

    @Test
    fun `the minimum envelope size is 1175 bytes`() {
        assertEquals(1175, MarmotPqWelcomeV1.MIN_SIZE)
        assertFailsWith<IllegalArgumentException> {
            MarmotPqWelcomeV1.parse(
                ByteArray(1174).also {
                    it[0] = 1
                    it[1] = 0x64
                    it[2] = 0x7a
                },
            )
        }
    }

    @Test
    fun `seal opens with the matching key and nothing else`() {
        val pair = XWing.generateKeyPair()
        val welcome = welcomeBytes(keyPackageRef)
        val sealed = MarmotPqWelcomeV1.seal(recipient, NostrWelcomeWrapKeyV1.of(pair), keyPackageRef, welcome)
        val envelope = MarmotPqWelcomeV1.parse(sealed)

        val candidate = MarmotPqWelcomeV1.Candidate(pair.privateKey, pair.publicKey, keyPackageRef)
        val plain = assertNotNull(MarmotPqWelcomeV1.tryOpen(envelope, recipient, candidate))
        val opened = MarmotPqWelcomeV1.decodePlain(plain)
        assertContentEquals(welcome, opened.mlsWelcome)
        assertNull(opened.ratchetTree)

        // Every input of hpke_info is bound: another account, KeyPackage, delivery kind or key fails.
        assertNull(MarmotPqWelcomeV1.tryOpen(envelope, ByteArray(32) { 0x23 }, candidate))
        assertNull(MarmotPqWelcomeV1.tryOpen(envelope, recipient, MarmotPqWelcomeV1.Candidate(pair.privateKey, pair.publicKey, ByteArray(48) { 0x34 })))
        assertNull(
            MarmotPqWelcomeV1.tryOpen(
                envelope,
                recipient,
                MarmotPqWelcomeV1.Candidate(pair.privateKey, pair.publicKey, keyPackageRef, MarmotPqWelcomeV1.DELIVERY_REINIT),
            ),
        )
        val other = XWing.generateKeyPair()
        assertNull(MarmotPqWelcomeV1.tryOpen(envelope, recipient, MarmotPqWelcomeV1.Candidate(other.privateKey, pair.publicKey, keyPackageRef)))

        // A flipped ciphertext byte fails the AEAD.
        val tampered = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertNull(MarmotPqWelcomeV1.tryOpen(MarmotPqWelcomeV1.parse(tampered), recipient, candidate))
    }

    @Test
    fun `a ratchet tree reference round trips`() {
        val reference =
            RatchetTreeReference(
                listOf(RatchetTreeLocator("blossom-v1", "https://blossom.invalid/abc")),
                "ab".repeat(32),
                4096,
                1_900_000_000uL,
            )
        val welcome = welcomeBytes(keyPackageRef)
        val payload = MarmotPqWelcomeV1.encodePayload(welcome, reference)
        val decoded = MarmotPqWelcomeV1.decodePayload(payload)
        assertEquals(reference, decoded.ratchetTree)
        assertContentEquals(welcome, decoded.mlsWelcome)
    }

    @Test
    fun `the envelope header is checked`() {
        val pair = XWing.generateKeyPair()
        val sealed = MarmotPqWelcomeV1.seal(recipient, NostrWelcomeWrapKeyV1.of(pair), keyPackageRef, welcomeBytes(keyPackageRef))
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.parse(sealed.copyOf().also { it[0] = 2 }) }
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.parse(sealed.copyOf().also { it[2] = 0x7b }) }
    }

    @Test
    fun `the plaintext framing is strict`() {
        val welcome = welcomeBytes(keyPackageRef)
        val good = MarmotPqWelcomeV1.pad(MarmotPqWelcomeV1.encodePayload(welcome, null))
        MarmotPqWelcomeV1.decodePlain(good)

        // Non-zero padding.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(good.copyOf().also { it[it.size - 1] = 1 }) }
        // Padding too long or too short.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(good + ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(good.copyOf(good.size - 1)) }
        // A length of zero, or one past the plaintext.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(good.copyOf().also { it.fill(0, 0, 4) }) }
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(good.copyOf().also { it[0] = 0x7f }) }
        // Shorter than the minimum.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePlain(ByteArray(35)) }
    }

    @Test
    fun `the payload is decoded strictly`() {
        val welcome = welcomeBytes(keyPackageRef)
        val payload = MarmotPqWelcomeV1.encodePayload(welcome, null)
        // A trailing byte.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePayload(payload + 0x00) }
        // has_ratchet_tree other than 0 or 1.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePayload(payload.copyOf().also { it[it.size - 1] = 2 }) }
        // An MLSMessage that is not a Welcome, and one that is not MLS 1.0.
        val notWelcome = welcome.copyOf().also { it[3] = WireFormat.GROUP_INFO.value.toByte() }
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePayload(MarmotPqWelcomeV1.encodePayload(notWelcome, null)) }
        val wrongVersion = welcome.copyOf().also { it[1] = 2 }
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePayload(MarmotPqWelcomeV1.encodePayload(wrongVersion, null)) }
        // The spec's synthetic 6-byte mls_welcome frames correctly but is no Welcome.
        assertFailsWith<IllegalArgumentException> { MarmotPqWelcomeV1.decodePayload("0600010003abcd00".hexToByteArray()) }
    }

    /** A structurally valid MLSMessage(mls_welcome) with one secrets entry for [ref]. */
    private fun welcomeBytes(ref: ByteArray): ByteArray {
        val welcome = Welcome(1, listOf(EncryptedGroupSecrets(ref, HpkeCiphertext(ByteArray(32) { 7 }, ByteArray(64) { 8 }))), ByteArray(80) { 9 })
        val payload = TlsWriter()
        welcome.encodeTls(payload)
        val framed = TlsWriter()
        MlsMessage(MlsMessage.MLS_VERSION_10, WireFormat.WELCOME, payload.toByteArray()).encodeTls(framed)
        return framed.toByteArray()
    }
}
