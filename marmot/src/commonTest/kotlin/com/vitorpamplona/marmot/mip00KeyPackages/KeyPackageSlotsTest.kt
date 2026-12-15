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
package com.vitorpamplona.marmot.mip00KeyPackages

import com.vitorpamplona.marmot.features.deviceGroup.PrivateKeyPackageRequest
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `foundation/key-packages.md`, "Devices and publication slots", and the kind 459 version 2 shape. */
class KeyPackageSlotsTest {
    private val primary = "11".repeat(32)

    @Test
    fun deriveSuiteSlotMatchesTheSpecVector() {
        // The spec's own vector: d_primary = 0x11 * 32, ciphersuite 0x0020.
        assertEquals("065cc2a7849248d2be4b28e06b083a9806350804eab30a9f928b463851e014a2", KeyPackageSlots.deriveSuiteSlotHex(primary, 0x0020))
    }

    @Test
    fun theClassicalSuiteStaysInThePrimarySlot() {
        assertEquals(primary, KeyPackageSlots.slotFor(primary, MlsCiphersuite.DEFAULT.id))
        assertEquals(KeyPackageSlots.deriveSuiteSlotHex(primary, 0x0020), KeyPackageSlots.slotFor(primary, 0x0020))
    }

    @Test
    fun aSecondarySlotPairsOnlyWhenThePrimaryListsItsSuite() {
        val secondary = KeyPackageSlots.deriveSuiteSlotHex(primary, 0x0020)
        assertTrue(KeyPackageSlots.pairs(primary, listOf(1, 0x0020), secondary, 0x0020))
        assertFalse(KeyPackageSlots.pairs(primary, listOf(1), secondary, 0x0020), "the primary must advertise the suite")
        assertFalse(KeyPackageSlots.pairs(primary, listOf(1, 0x0020), primary, 0x0020), "a slot never pairs with itself")
        assertFalse(KeyPackageSlots.pairs(primary, listOf(1, 0x0020, 3), KeyPackageSlots.deriveSuiteSlotHex(primary, 3), 0x0020), "a slot derived for another suite")
        assertFalse(KeyPackageSlots.pairs(primary, listOf(1), primary, 1), "0x0001 is never a secondary")
    }

    @Test
    fun preferenceOrderPutsThePostQuantumSuiteFirst() {
        assertEquals(listOf(0x0020, 1), MlsCiphersuite.preferenceOrder(listOf(1, 0x0020)))
        assertEquals(listOf(1), MlsCiphersuite.preferenceOrder(emptyList()))
        // A suite the engine cannot run (0x0002, P-256) is dropped.
        assertEquals(listOf(1), MlsCiphersuite.preferenceOrder(listOf(2, 1)))
    }

    @Test
    fun privateKeyPackageRequestsCarryTheirSuite() {
        val from = "aa".repeat(32)
        val to = "bb".repeat(32)
        val v1 = PrivateKeyPackageRequest(from, to, 10)
        assertEquals("""{"v":1,"from":"$from","to":"$to","want":10}""", v1.content())
        assertEquals(v1, PrivateKeyPackageRequest.parse(v1.content()))

        val v2 = PrivateKeyPackageRequest(from, to, 10, 0x0020)
        // The spec's example shape, byte for byte.
        assertEquals("""{"v":2,"from":"$from","to":"$to","want":10,"ciphersuite":"0x0020"}""", v2.content())
        assertEquals(v2, PrivateKeyPackageRequest.parse(v2.content()))
        assertEquals(1, PrivateKeyPackageRequest.parse("""{"v":2,"from":"$from","to":"$to","want":3,"ciphersuite":"0x0001"}""")?.ciphersuite)

        assertNull(PrivateKeyPackageRequest.parse("""{"v":2,"from":"$from","to":"$to","want":10}"""), "version 2 names a suite")
        assertNull(PrivateKeyPackageRequest.parse("""{"v":1,"from":"$from","to":"$to","want":10,"ciphersuite":"0x0020"}"""), "version 1 names none")
        assertNull(PrivateKeyPackageRequest.parse("""{"v":2,"from":"$from","to":"$to","want":10,"ciphersuite":"0x0020X"}"""))
        assertNull(PrivateKeyPackageRequest.parse("""{"v":2,"from":"$from","to":"$to","want":10,"ciphersuite":"0x00AB"}"""), "lowercase hex only")
    }
}
