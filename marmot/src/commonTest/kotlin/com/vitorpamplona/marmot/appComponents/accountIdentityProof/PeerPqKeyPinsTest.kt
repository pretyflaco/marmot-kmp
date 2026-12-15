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

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PeerPqKeyPinsTest {
    private val me = "0".repeat(64)
    private val bob = "b".repeat(64)
    private val group = "9".repeat(64)
    private val k1 = "1".repeat(64)
    private val k2 = "2".repeat(64)

    @Test
    fun firstContactPinsAndAConflictAlertsUntilConfirmed() =
        runTest {
            val store = InMemoryPeerPqKeyPinStore()
            val pins = PeerPqKeyPins(store, me).also { it.restore() }
            assertNull(pins.checkKeyPackage(bob, k1, now = 10))
            assertEquals(k1, pins.pinFor(bob)!!.pqPubKeyHash)
            assertNull(pins.checkKeyPackage(bob, k1))
            val alert = assertNotNull(pins.checkKeyPackage(bob, k2))
            assertEquals(PeerPqKeyPins.AlertKind.KEY_CHANGED, alert.kind)
            assertEquals(PeerPqKeyPins.AlertKind.DOWNGRADE, pins.checkKeyPackage(bob, null)!!.kind)
            // The own account is never pinned.
            assertNull(pins.checkKeyPackage(me, k1))
            assertNull(pins.pinFor(me))

            // State survives a restart.
            val again = PeerPqKeyPins(store, me).also { it.restore() }
            assertEquals(k1, again.pinFor(bob)!!.pqPubKeyHash)
            assertEquals(2, again.alerts.value.size)

            again.confirm(bob, k2)
            assertEquals(k2, again.pinFor(bob)!!.pqPubKeyHash)
            assertTrue(again.pinFor(bob)!!.confirmed)
            assertTrue(again.alerts.value.isEmpty())
            assertFailsWith<IllegalArgumentException> { again.confirm(me, k1) }
        }

    @Test
    fun groupScansPinAlertAndDetectDowngrades() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            val first = pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            assertTrue(first.isEmpty())
            assertEquals(k1, pins.pinFor(bob)!!.pqPubKeyHash)
            val changed = pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k2)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(PeerPqKeyPins.AlertKind.KEY_CHANGED, changed.single().kind)
            // Repeating the same state raises nothing new.
            assertTrue(pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k2)), PeerPqKeyPins.AlertSource.COMMIT).isEmpty())
            val dropped = pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(PeerPqKeyPins.AlertKind.DOWNGRADE, dropped.single().kind)
            // A Welcome tree with the pinned key passes; another key is a conflict.
            assertTrue(pins.welcomeConflicts("8".repeat(64), listOf(PeerPqKeyPins.LeafObservation(0, bob, k1))).isEmpty())
            assertEquals(1, pins.welcomeConflicts("8".repeat(64), listOf(PeerPqKeyPins.LeafObservation(0, bob, k2))).size)
            pins.dismiss(dropped.single())
            assertEquals(k1, pins.pinFor(bob)!!.pqPubKeyHash)
            pins.forgetGroup(group)
            assertTrue(pins.alertsFor(group).isEmpty())
        }

    @Test
    fun anUnreadableStoreFailsChecksClosed() =
        runTest {
            val broken =
                object : PeerPqKeyPinStore {
                    override suspend fun load(): ByteArray? = throw IllegalStateException("locked")

                    override suspend fun save(bytes: ByteArray) {}
                }
            val pins = PeerPqKeyPins(broken, me).also { it.restore() }
            assertNotNull(pins.unavailableReason)
            assertFailsWith<IllegalStateException> { pins.checkKeyPackage(bob, k1) }
        }
}
