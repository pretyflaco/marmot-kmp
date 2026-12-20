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

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `app-components/nostr-welcome-wrap-key-v1.md`: the canonical encoding and the validation a sender runs. */
class NostrWelcomeWrapKeyV1Test {
    private val syntheticKey = ByteArray(XWing.PUBLIC_KEY_SIZE) { 0x01 }

    @Test
    fun `the spec's canonical encoding vector`() {
        val encoded = NostrWelcomeWrapKeyV1(0x647a, syntheticKey).encode()
        assertEquals(1220, encoded.size)
        assertEquals("647a44c001010101", encoded.copyOfRange(0, 8).toHexKey())
        assertEquals("9c4dfd3fcc36f80cfba9a6dc555e8fcc6b342c33957ddbebd0c08f1623751292", sha256(encoded).toHexKey())
        // The vector's key is valid by construction, so it decodes back.
        val decoded = assertNotNull(NostrWelcomeWrapKeyV1.decode(encoded))
        assertContentEquals(syntheticKey, decoded.publicKey)
    }

    @Test
    fun `a generated key round trips`() {
        val pair = XWing.generateKeyPair()
        val entry = NostrWelcomeWrapKeyV1.of(pair)
        assertEquals(NostrWelcomeWrapKeyV1.ENCODED_SIZE, entry.encode().size)
        assertContentEquals(pair.publicKey, assertNotNull(NostrWelcomeWrapKeyV1.decode(entry.encode())).publicKey)
    }

    @Test
    fun `an unknown KEM is refused`() {
        assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x0020, syntheticKey).encode()))
    }

    @Test
    fun `a wrong key length is refused`() {
        assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x647a, syntheticKey.copyOf(1215)).encode()))
        assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x647a, syntheticKey + 0x01).encode()))
    }

    @Test
    fun `trailing bytes are refused`() {
        assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x647a, syntheticKey).encode() + 0x00))
    }

    @Test
    fun `a non-minimal length prefix is refused`() {
        // 1216 needs two varint bytes; a four-byte prefix with the same value is not canonical.
        val w = TlsWriter()
        w.putUint16(0x647a)
        w.putBytes(byteArrayOf(0x80.toByte(), 0x00, 0x04, 0xc0.toByte()))
        w.putBytes(syntheticKey)
        assertNull(NostrWelcomeWrapKeyV1.decode(w.toByteArray()))
    }

    @Test
    fun `an ML-KEM coefficient at or above q is refused`() {
        // The first 12-bit coefficient is bytes 0..1: 0xFF, 0x0F -> 0xFFF = 4095 >= 3329.
        val bad = syntheticKey.copyOf()
        bad[0] = 0xFF.toByte()
        bad[1] = 0x0F
        assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x647a, bad).encode()))
    }

    @Test
    fun `a low-order X25519 half is refused`() {
        // u = 0 and u = 1 are low-order points: the shared secret with any scalar is zero.
        for (u in listOf(0, 1)) {
            val bad = syntheticKey.copyOf()
            for (i in 1184 until 1216) bad[i] = 0
            bad[1184] = u.toByte()
            assertNull(NostrWelcomeWrapKeyV1.decode(NostrWelcomeWrapKeyV1(0x647a, bad).encode()), "u=$u")
        }
        assertTrue(XWing.isValidPublicKey(syntheticKey))
    }
}
