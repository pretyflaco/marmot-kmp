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
package com.vitorpamplona.marmot.features.ratchetTreeReference

import com.vitorpamplona.crypto.random.RandomInstance
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `features/ratchet-tree-reference.md`: the `ratchet_tree` tag and the encrypted blob. */
class RatchetTreeReferenceTest {
    private val hash = "ab".repeat(32)
    private val reference =
        RatchetTreeReference(
            locators = listOf(RatchetTreeLocator.blossom("https://blossom.example/", hash), RatchetTreeLocator("other-v1", "x y")),
            blobSha256 = hash,
            blobSize = 1_000,
            availableUntil = 1_900_000_000uL,
        )

    @Test
    fun theTagCarriesTheFieldsInOrder() {
        assertContentEquals(
            arrayOf("ratchet_tree", "1", hash, "1000", "1900000000", "blossom-v1 https://blossom.example/$hash", "other-v1 x y"),
            reference.toTag(),
        )
        assertEquals(reference, RatchetTreeReference.parse(reference.toTag()))
        assertEquals(reference, RatchetTreeReference.fromTags(arrayOf(arrayOf("e", "00"), reference.toTag())))
        assertNull(RatchetTreeReference.fromTags(arrayOf(arrayOf("e", "00"))))
    }

    @Test
    fun aMalformedTagIsRefused() {
        val tag = reference.toTag()

        fun bad(edit: (Array<String>) -> Array<String>) = assertFailsWith<IllegalArgumentException> { RatchetTreeReference.parse(edit(tag.copyOf())) }
        bad { it.also { t -> t[1] = "2" } }
        bad { it.also { t -> t[2] = hash.uppercase() } }
        bad { it.also { t -> t[3] = "01000" } }
        bad { it.also { t -> t[3] = "63" } }
        bad { it.also { t -> t[3] = "4294967296" } }
        bad { it.also { t -> t[4] = "-1" } }
        bad { it.also { t -> t[5] = "nospace" } }
        bad { it.also { t -> t[5] = "Blossom-v1 https://x/$hash" } }
        bad { it.copyOfRange(0, 5) }
        bad { it + arrayOf("a-v1 1", "b-v1 2", "c-v1 3") }
        bad { it + arrayOf(it[5]) }
        // Two tags make the delivery malformed too.
        assertFailsWith<IllegalArgumentException> { RatchetTreeReference.fromTags(arrayOf(tag, tag)) }
        // available_until is a full unsigned 64-bit integer.
        assertEquals(ULong.MAX_VALUE, RatchetTreeReference.parse(tag.copyOf().also { it[4] = ULong.MAX_VALUE.toString() }).availableUntil)
    }

    @Test
    fun onlyBlossomFetchUrlsOfTheHashAreFollowed() {
        assertEquals(listOf("https://blossom.example/$hash"), reference.usableBlossomUrls())
        assertFalse(RatchetTreeReference.isBlossomFetchUrl("https://blossom.example/$hash.bin", hash))
        assertFalse(RatchetTreeReference.isBlossomFetchUrl("https://blossom.example/$hash?x=1", hash))
        assertFalse(RatchetTreeReference.isBlossomFetchUrl("https://blossom.example/${"cd".repeat(32)}", hash))
        assertFalse(RatchetTreeReference.isBlossomFetchUrl("ftp://blossom.example/$hash", hash))
        assertTrue(RatchetTreeReference.isBlossomFetchUrl("http://127.0.0.1:8456/$hash", hash))
        // A URL with no host names no server.
        assertFalse(RatchetTreeReference.isBlossomFetchUrl("https:///$hash", hash))
        // Past 2^30 bytes the padding would overflow: refused, not looped on forever.
        assertFailsWith<IllegalArgumentException> { RatchetTreeBlob.paddedLen((1 shl 30) + 1) }
    }

    @Test
    fun paddedLenIsNip44sWithoutItsCap() {
        assertEquals(32, RatchetTreeBlob.paddedLen(1))
        assertEquals(32, RatchetTreeBlob.paddedLen(32))
        assertEquals(64, RatchetTreeBlob.paddedLen(33))
        assertEquals(256, RatchetTreeBlob.paddedLen(256))
        assertEquals(320, RatchetTreeBlob.paddedLen(257))
        assertEquals(1024, RatchetTreeBlob.paddedLen(1000))
        assertEquals(98_304, RatchetTreeBlob.paddedLen(90_000))
        assertEquals(64, RatchetTreeBlob.blobSize(1))
    }

    @Test
    fun theBlobOpensOnlyUnderItsKey() {
        val key = RandomInstance.bytes(32)
        val tree = RandomInstance.bytes(777)
        val blob = RatchetTreeBlob.seal(tree, key)
        assertEquals(RatchetTreeBlob.blobSize(tree.size), blob.size)
        assertContentEquals(tree, RatchetTreeBlob.open(blob, key))
        assertFailsWith<IllegalArgumentException> { RatchetTreeBlob.open(blob, RandomInstance.bytes(32)) }
        assertFailsWith<IllegalArgumentException> { RatchetTreeBlob.open(blob.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }, key) }
        assertFailsWith<IllegalArgumentException> { RatchetTreeBlob.open(blob.copyOfRange(0, 40), key) }
    }
}
