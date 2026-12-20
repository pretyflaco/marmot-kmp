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
    private val k3 = "3".repeat(64)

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
    fun aWelcomeLeafOfAPinnedAccountWithoutAVerifiedKeyIsAConflict() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            // marmot#564: an invalid optional proof counts as missing, and missing v3 holds the Welcome.
            val held = pins.welcomeConflicts("8".repeat(64), listOf(PeerPqKeyPins.LeafObservation(0, bob, null)))
            assertEquals(PeerPqKeyPins.AlertKind.DOWNGRADE, held.single().kind)
            // An unpinned account's leaf without a key holds nothing.
            assertTrue(pins.welcomeConflicts("8".repeat(64), listOf(PeerPqKeyPins.LeafObservation(0, "c".repeat(64), null))).isEmpty())
        }

    @Test
    fun anAddOfAPinnedAccountWithoutAKeyAlertsAndARoutineClassicalUpdateDoesNot() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            val carol = "c".repeat(64)
            // First scan: bob pinned through leaf 1, carol's leaf 2 never carried a key.
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, carol, null)), PeerPqKeyPins.AlertSource.COMMIT)
            // A Commit adds leaf 3 of bob without 0x8011: an Add lacking v3 (marmot#564).
            val added =
                pins.scanGroup(
                    group,
                    listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, carol, null), PeerPqKeyPins.LeafObservation(3, bob, null)),
                    PeerPqKeyPins.AlertSource.COMMIT,
                )
            assertEquals(PeerPqKeyPins.AlertKind.DOWNGRADE, added.single().kind)
            assertEquals(bob, added.single().account)
            // The pin stays: a Commit never replaces or clears it.
            assertEquals(k1, pins.pinFor(bob)!!.pqPubKeyHash)
            // Carol's leaf had no key before and has none now: nothing new.
            assertTrue(pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, carol, null), PeerPqKeyPins.LeafObservation(3, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).isEmpty())
        }

    @Test
    fun firstContactPinsEveryKeyOneSelectionShows() =
        runTest {
            val store = InMemoryPeerPqKeyPinStore()
            val pins = PeerPqKeyPins(store, me).also { it.restore() }
            // Two devices of bob that have not shared the account's key yet: both are pinned.
            assertTrue(pins.checkKeyPackages(bob, listOf(k1, k2)).isEmpty())
            assertEquals(setOf(k1, k2), pins.pinFor(bob)!!.pqPubKeyHashes)
            assertTrue(pins.checkKeyPackages(bob, listOf(k2)).isEmpty())
            assertTrue(pins.checkKeyPackages(bob, listOf(k1)).isEmpty())
            // A key outside the set still alerts and refuses.
            assertEquals(k3, pins.checkKeyPackages(bob, listOf(k1, k3)).single().observedHash)
            assertEquals(1, pins.alerts.value.size)
            // A later selection that admits every key it shows clears the account's KeyPackage alerts.
            assertTrue(pins.checkKeyPackages(bob, listOf(k1, k2)).isEmpty())
            assertTrue(pins.alerts.value.isEmpty())

            // The whole set survives a restart.
            val again = PeerPqKeyPins(store, me).also { it.restore() }
            assertEquals(setOf(k1, k2), again.pinFor(bob)!!.pqPubKeyHashes)
            assertNull(again.checkKeyPackage(bob, k1))
            assertNull(again.checkKeyPackage(bob, k2))
        }

    @Test
    fun confirmingAddsTheKeyToTheSet() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            assertNull(pins.checkKeyPackage(bob, k1))
            assertNotNull(pins.checkKeyPackage(bob, k2))
            pins.confirm(bob, k2)
            assertEquals(setOf(k1, k2), pins.pinFor(bob)!!.pqPubKeyHashes)
            assertNull(pins.checkKeyPackage(bob, k1), "the first key stays pinned")
            assertNull(pins.checkKeyPackage(bob, k2))
            // Confirming no key clears the set.
            pins.confirm(bob, null)
            assertNull(pins.pinFor(bob))
        }

    @Test
    fun aLeafMovingBetweenPinnedKeysRaisesNothingAndTheOldKeyGoes() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            // One scan shows two devices of bob with their own keys: both are pinned.
            val first =
                pins.scanGroup(
                    group,
                    listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, bob, k2)),
                    PeerPqKeyPins.AlertSource.COMMIT,
                )
            assertTrue(first.isEmpty())
            assertEquals(setOf(k1, k2), pins.pinFor(bob)!!.pqPubKeyHashes)
            // The second device takes the account's key (kind 478): no alert, and k2 leaves the set.
            val moved =
                pins.scanGroup(
                    group,
                    listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, bob, k1)),
                    PeerPqKeyPins.AlertSource.COMMIT,
                )
            assertTrue(moved.isEmpty())
            assertEquals(setOf(k1), pins.pinFor(bob)!!.pqPubKeyHashes)
            assertNotNull(pins.checkKeyPackage(bob, k2), "the key the device left is not pinned any more")
            // A key outside the set in a leaf still alerts.
            val swapped =
                pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k3), PeerPqKeyPins.LeafObservation(2, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(k3, swapped.single().observedHash)
        }

    @Test
    fun aSupersededKeyStaysWhileAnotherLeafCarriesIt() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            val other = "7".repeat(64)
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, bob, k2)), PeerPqKeyPins.AlertSource.COMMIT)
            pins.scanGroup(other, listOf(PeerPqKeyPins.LeafObservation(4, bob, k2)), PeerPqKeyPins.AlertSource.COMMIT)
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1), PeerPqKeyPins.LeafObservation(2, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(setOf(k1, k2), pins.pinFor(bob)!!.pqPubKeyHashes, "another group's leaf still shows k2")
            pins.scanGroup(other, listOf(PeerPqKeyPins.LeafObservation(4, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(setOf(k1), pins.pinFor(bob)!!.pqPubKeyHashes)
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

    @Test
    fun aDismissedDowngradeStaysDismissedOnTheNextCommit() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            val dropped = pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).single()
            pins.dismiss(dropped)
            // The next Commit leaves bob's leaf as it is: nothing is raised again.
            assertTrue(pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).isEmpty())
            assertTrue(pins.alertsFor(group).isEmpty())
            // Clearing the pins accepts the downgrade too.
            pins.confirm(bob, null)
            assertTrue(pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).isEmpty())
            // A leaf that gets a key back and loses it again alerts again.
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            assertEquals(
                PeerPqKeyPins.AlertKind.DOWNGRADE,
                pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).single().kind,
            )
        }

    @Test
    fun confirmingANewKeyKeepsTheAccountsDowngradeAlertsElsewhere() =
        runTest {
            val pins = PeerPqKeyPins(null, me)
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k1)), PeerPqKeyPins.AlertSource.COMMIT)
            val dropped = pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, null)), PeerPqKeyPins.AlertSource.COMMIT).single()
            assertNotNull(pins.checkKeyPackage(bob, k2))
            pins.confirm(bob, k2)
            assertEquals(listOf(dropped.key), pins.alerts.value.map { it.key }, "the downgrade in the group is still shown")
        }

    @Test
    fun aStoreInAFormatThisReleaseCannotReadIsNotOverwritten() =
        runTest {
            val store = InMemoryPeerPqKeyPinStore()
            val future = "marmot-pq-pins-v2\nP\t${bob}\t${k1}\t1\t1\n".encodeToByteArray()
            store.save(future)
            val pins = PeerPqKeyPins(store, me).also { it.restore() }
            assertNotNull(pins.unavailableReason, "an unknown format fails closed")
            assertFailsWith<IllegalStateException> { pins.checkKeyPackage(bob, k2) }
            pins.scanGroup(group, listOf(PeerPqKeyPins.LeafObservation(1, bob, k2)), PeerPqKeyPins.AlertSource.COMMIT)
            assertTrue(store.load()!!.contentEquals(future), "the stored pins are left as they were")
        }
}
