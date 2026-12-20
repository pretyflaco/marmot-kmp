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
package com.vitorpamplona.marmot.client

import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV2
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqIdentity
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.InMemoryAccountPqSeedStore
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageSlots
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The post-quantum ciphersuite `0x0020` end to end through [MarmotManager]: the multi-suite
 * KeyPackage slots (`foundation/key-packages.md`, "Devices and publication slots"), invite
 * selection by logical device, founding-suite choice, and a `0x0020` group that invites, joins and
 * talks. A classical-only client publishes exactly what it did before.
 */
class MarmotPostQuantumSuiteTest {
    private val nostrGroupId = "5".repeat(64)
    private val pq = MlsCiphersuite.PQ

    private class Member(
        suites: List<Int>,
        pqIdentity: Boolean = false,
    ) {
        val signer = NostrSignerInternal(KeyPair())
        val manager =
            MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY).also {
                it.supportedCiphersuites = suites
                if (pqIdentity) it.pqIdentity = AccountPqIdentity(InMemoryAccountPqSeedStore(), signer.pubKey)
            }
        val pubKey get() = signer.pubKey

        /** The primary KeyPackage, then every secondary one. */
        suspend fun publish(): List<KeyPackageEvent> {
            val primary = manager.generateKeyPackageEvent(relays = emptyList())
            return listOf(primary) + manager.replaceStaleKeyPackages(emptyList())
        }
    }

    private fun KeyPackageEvent.decoded() = KeyPackageUtils.decodeKeyPackage(Base64.decode(content))

    @Test
    fun aClassicalClientPublishesOnlyItsPrimary() =
        runBlocking<Unit> {
            val bob = Member(listOf(1))
            val published = bob.publish()
            assertEquals(1, published.size)
            assertEquals("0x0001", published.single().mlsCiphersuite())
            assertEquals(
                listOf(1),
                published
                    .single()
                    .decoded()
                    .leafNode.capabilities.ciphersuites,
            )
        }

    @Test
    fun aPostQuantumClientPublishesItsSuiteInTheDerivedSlot() =
        runBlocking<Unit> {
            val bob = Member(listOf(1, pq.id))
            val (primary, secondary) = bob.publish()
            assertEquals("0x0001", primary.mlsCiphersuite())
            assertTrue(
                pq.id in
                    primary
                        .decoded()
                        .leafNode.capabilities.ciphersuites,
                "the primary lists the suite it publishes elsewhere",
            )
            assertEquals("0x0020", secondary.mlsCiphersuite())
            assertEquals(KeyPackageSlots.deriveSuiteSlotHex(primary.dTag(), pq.id), secondary.dTag())
            val keyPackage = secondary.decoded()
            assertEquals(pq.id, keyPackage.cipherSuite)
            assertEquals(48, keyPackage.reference().size, "a SHA-384 suite's KeyPackageRef is Nh = 48 bytes")
            assertTrue(KeyPackageUtils.isCryptographicallyValid(secondary))
            assertTrue(KeyPackageUtils.isCryptographicallyValid(primary))
            // Both are one logical device, so an inviter counts it once.
            val ranked = KeyPackageUtils.rankedCandidates(listOf(primary, secondary), bob.pubKey, TimeUtils.now()) { true }
            assertEquals(1, KeyPackageUtils.logicalDevices(ranked).size)
            // A link names the secondary KeyPackage, and the device's roster slot is its primary
            // (MDK `resolve_canonical_roster_slot`); with no primary listing the suite, none.
            assertEquals(primary.dTag(), KeyPackageUtils.canonicalSlot(secondary, listOf(primary, secondary)))
            assertEquals(primary.dTag(), KeyPackageUtils.canonicalSlot(primary, emptyList()))
            assertNull(KeyPackageUtils.canonicalSlot(secondary, listOf(secondary)))
            // Nothing more to publish until a Welcome consumes one.
            assertTrue(bob.manager.replaceStaleKeyPackages(emptyList()).isEmpty())
        }

    @Test
    fun turningTheSuiteOffDeletesItsSlotAndReplacesThePrimary() =
        runBlocking<Unit> {
            val bob = Member(listOf(1, pq.id))
            val (primary, secondary) = bob.publish()
            assertNull(bob.manager.droppedCiphersuiteSlotDeletion(), "nothing to delete while the suite is on")

            bob.manager.supportedCiphersuites = listOf(1)
            val deletion = assertNotNull(bob.manager.droppedCiphersuiteSlotDeletion())
            assertEquals(listOf("${KeyPackageEvent.KIND}:${bob.pubKey}:${secondary.dTag()}"), deletion.tags.filter { it[0] == "a" }.map { it[1] })
            // An inviter drops the deleted slot: the device is its primary alone.
            val ranked = KeyPackageUtils.rankedCandidates(listOf(primary, secondary, deletion), bob.pubKey, TimeUtils.now()) { true }
            assertEquals(listOf(primary.id), ranked.map { it.event.id })
            // The primary is replaced in its own slot, without the suite.
            val replaced = bob.manager.replaceStaleKeyPackages(emptyList())
            assertEquals(listOf(primary.dTag()), replaced.map { it.dTag() })
            assertEquals(
                listOf(1),
                replaced
                    .single()
                    .decoded()
                    .leafNode.capabilities.ciphersuites,
            )

            // Once a relay took the deletion, the slot is not deleted or minted into again.
            bob.manager.confirmDroppedCiphersuiteSlotsDeleted(deletion)
            assertNull(bob.manager.droppedCiphersuiteSlotDeletion())
            assertTrue(bob.manager.replaceStaleKeyPackages(emptyList()).isEmpty())

            // Turned back on, the suite gets its derived slot back.
            bob.manager.supportedCiphersuites = listOf(1, pq.id)
            val again = bob.manager.replaceStaleKeyPackages(emptyList())
            assertEquals(listOf("0x0001", "0x0020"), again.map { it.mlsCiphersuite() })
            assertEquals(secondary.dTag(), again[1].dTag())
        }

    @Test
    fun aConsumedSecondaryOfASuiteTurnedOffIsDeletedNotRefilledWithTheClassicalSuite() =
        runBlocking<Unit> {
            val alice = Member(listOf(1, pq.id))
            val bob = Member(listOf(1, pq.id))
            val bobs = bob.publish()
            alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("pq", ""), ciphersuite = pq)
            val selected = KeyPackageUtils.selectAllForInvite(bobs, bob.pubKey, TimeUtils.now(), alice.manager.inviteCompatibility(nostrGroupId))
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, selected, emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))

            // The Welcome consumed the 0x0020 KeyPackage; then the user turns the suite off.
            bob.manager.supportedCiphersuites = listOf(1)
            val rotated = bob.manager.rotateConsumedKeyPackages(emptyList())
            // "MUST NOT publish 0x0001 into a derived secondary slot" (foundation/key-packages.md).
            assertTrue(rotated.none { it.dTag() == bobs[1].dTag() }, "nothing is minted into the dropped suite's slot")
            // The consumed copy is still on the relays, so the slot is deleted like any dropped suite's.
            val deletion = assertNotNull(bob.manager.droppedCiphersuiteSlotDeletion())
            assertTrue(deletion.tags.any { it[0] == "a" && it[1].endsWith(":${bobs[1].dTag()}") })
            bob.manager.confirmDroppedCiphersuiteSlotsDeleted(deletion)
            assertNull(bob.manager.droppedCiphersuiteSlotDeletion())
            assertTrue(bob.manager.rotateConsumedKeyPackages(emptyList()).none { it.dTag() == bobs[1].dTag() })
        }

    @Test
    fun aStaleSecondaryOfASuiteTurnedOffIsNotReplacedWithTheClassicalSuite() =
        runBlocking<Unit> {
            val bob = Member(listOf(1, pq.id), pqIdentity = true)
            val (primary, secondary) = bob.publish()
            // The suite goes off and, before the deletion is confirmed, the account's key changes
            // (a kind 478 adoption): every active slot now carries a stale 0x8011.
            bob.manager.supportedCiphersuites = listOf(1)
            bob.manager.pqIdentity = AccountPqIdentity(InMemoryAccountPqSeedStore(), bob.pubKey)
            val replaced = bob.manager.replaceStaleKeyPackages(emptyList())
            assertEquals(listOf(primary.dTag()), replaced.map { it.dTag() }, "only the primary is replaced")
            assertEquals(listOf("0x0001"), replaced.map { it.mlsCiphersuite() })
            val deletion = assertNotNull(bob.manager.droppedCiphersuiteSlotDeletion(), "the dropped slot is still deleted")
            assertTrue(deletion.tags.any { it[0] == "a" && it[1].endsWith(":${secondary.dTag()}") })
        }

    @Test
    fun aClassicalPrimaryIsReplacedWhenTheSuiteIsTurnedOn() =
        runBlocking<Unit> {
            val bob = Member(listOf(1))
            val before = bob.manager.generateKeyPackageEvent(relays = emptyList())
            bob.manager.supportedCiphersuites = listOf(1, pq.id)
            val replaced = bob.manager.replaceStaleKeyPackages(emptyList())
            assertEquals(listOf("0x0001", "0x0020"), replaced.map { it.mlsCiphersuite() })
            assertEquals(before.dTag(), replaced[0].dTag(), "the primary is replaced in its own slot")
            assertTrue(
                pq.id in
                    replaced[0]
                        .decoded()
                        .leafNode.capabilities.ciphersuites,
            )
        }

    @Test
    fun aSuiteTheEngineCannotRunIsRefused() {
        val bob = Member(listOf(1))
        assertFailsWith<IllegalArgumentException> { bob.manager.supportedCiphersuites = listOf(1, 2) }
    }

    @Test
    fun theFoundingSuiteIsTheStrongestEveryInviteeHas() =
        runBlocking<Unit> {
            val alice = Member(listOf(1, pq.id))
            val bob = Member(listOf(1, pq.id))
            val carol = Member(listOf(1))
            val bobs = bob.publish()
            val carols = carol.publish()
            assertEquals(pq, alice.manager.foundingCiphersuite(mapOf(bob.pubKey to bobs)))
            assertEquals(MlsCiphersuite.DEFAULT, alice.manager.foundingCiphersuite(mapOf(bob.pubKey to bobs, carol.pubKey to carols)))
            // A classical creator founds classical whatever the invitees run.
            assertEquals(MlsCiphersuite.DEFAULT, carol.manager.foundingCiphersuite(mapOf(bob.pubKey to bobs)))
        }

    @Test
    fun aPostQuantumGroupInvitesJoinsAndTalks() =
        runBlocking<Unit> {
            val alice = Member(listOf(1, pq.id))
            val bob = Member(listOf(1, pq.id))
            val bobs = bob.publish()
            alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("pq", ""), ciphersuite = pq)
            assertEquals(
                pq.id,
                alice.manager.groupManager
                    .getGroup(nostrGroupId)!!
                    .cipherSuite.id,
            )

            // The group's compatibility picks bob's 0x0020 KeyPackage, never his primary.
            val selected = KeyPackageUtils.selectAllForInvite(bobs, bob.pubKey, TimeUtils.now(), alice.manager.inviteCompatibility(nostrGroupId))
            assertEquals(listOf(bobs[1].id), selected.map { it.id })

            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, selected, emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            val bobGroup = bob.manager.groupManager.getGroup(nostrGroupId)!!
            assertEquals(pq.id, bobGroup.cipherSuite.id)
            assertEquals(alice.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))

            val hello =
                alice.manager
                    .buildTextMessage(nostrGroupId, "post-quantum hello")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(hello))
            val reply =
                bob.manager
                    .buildTextMessage(nostrGroupId, "and back")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(alice.manager.ingest(reply))

            // The consumed 0x0020 KeyPackage is replaced in its own derived slot, on its own suite.
            val rotated = bob.manager.rotateConsumedKeyPackages(emptyList())
            assertEquals(listOf(bobs[1].dTag()), rotated.map { it.dTag() })
            assertEquals("0x0020", rotated.single().mlsCiphersuite())
        }

    /** The `0x8011` key a KeyPackage's leaf carries, verified under its own suite. */
    private fun KeyPackageEvent.pqKey(): ByteArray? {
        val keyPackage = decoded()
        return AccountIdentityProofs.verifiedPqPubKey(keyPackage.leafNode, checkNotNull(AccountIdentityProofV2.ciphersuiteOf(keyPackage)))
    }

    @Test
    fun everySuitesKeyPackageCarriesTheAccountsPostQuantumProof() =
        runBlocking<Unit> {
            val bob = Member(listOf(1, pq.id), pqIdentity = true)
            val (primary, secondary) = bob.publish()
            val key = checkNotNull(bob.manager.pqIdentity).keyPair().publicKey
            // The secondary slot's 0x0020 KeyPackage binds its ML-DSA-44 leaf key under 0x0020.
            assertContentEquals(key, primary.pqKey(), "the 0x0001 primary carries 0x8011")
            assertContentEquals(key, secondary.pqKey(), "the 0x0020 secondary carries 0x8011")
            // Neither counts as stale, so nothing is minted again.
            assertTrue(bob.manager.replaceStaleKeyPackages(emptyList()).isEmpty())
        }

    @Test
    fun aPostQuantumGroupOfPostQuantumIdentitiesRequiresTheV3Proof() =
        runBlocking<Unit> {
            val alice = Member(listOf(1, pq.id), pqIdentity = true)
            val bob = Member(listOf(1, pq.id), pqIdentity = true)
            val bobs = bob.publish()
            alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("pq", ""), ciphersuite = pq)
            val selected = KeyPackageUtils.selectAllForInvite(bobs, bob.pubKey, TimeUtils.now(), alice.manager.inviteCompatibility(nostrGroupId))
            assertEquals(listOf(bobs[1].id), selected.map { it.id })
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, selected, emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))

            // "New group selection": every leaf carries a valid 0x8011 under 0x0020, so {0x8011}.
            for (member in listOf(alice, bob)) {
                val status = checkNotNull(member.manager.pqGroupStatus(nostrGroupId))
                assertTrue(status.required.v3 && !status.required.v2, "the founded 0x0020 group requires {0x8011}")
                assertEquals(2, status.members.size)
                assertTrue(status.members.all { it.pqPubKeyHash != null }, "every leaf's 0x8011 verifies under 0x0020")
                assertTrue(status.activationBlockers.isEmpty())
            }

            val hello =
                alice.manager
                    .buildTextMessage(nostrGroupId, "post-quantum, both ways")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(hello))
            // A self-update keeps bob's 0x8011 (the policy checks his new leaf under 0x0020).
            val update = bob.manager.selfUpdate(nostrGroupId, emptyList())
            assertIs<MarmotIngestResult.Commit>(alice.manager.ingest(update.signedEvent))
            assertEquals(alice.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))
        }

    @Test
    fun aClassicalGroupStillInvitesThePrimary() =
        runBlocking<Unit> {
            val alice = Member(listOf(1, pq.id))
            val bob = Member(listOf(1, pq.id))
            val bobs = bob.publish()
            alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("classic", ""))
            val selected = KeyPackageUtils.selectAllForInvite(bobs, bob.pubKey, TimeUtils.now(), alice.manager.inviteCompatibility(nostrGroupId))
            assertEquals(listOf(bobs[0].id), selected.map { it.id })
            // Without a group: one candidate per logical device, the 0x0001 one.
            assertEquals(listOf(bobs[0].id), KeyPackageUtils.selectAllForInvite(bobs, bob.pubKey).map { it.id })
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, selected, emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertEquals(
                1,
                bob.manager.groupManager
                    .getGroup(nostrGroupId)!!
                    .cipherSuite.id,
            )
        }

    @Test
    fun aGroupOfASuiteNotTurnedOnIsRefused() =
        runBlocking<Unit> {
            val alice = Member(listOf(1))
            assertFailsWith<IllegalArgumentException> {
                alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), null, ciphersuite = pq)
            }
        }
}
