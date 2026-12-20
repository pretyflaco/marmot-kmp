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
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobs
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip59Giftwrap.seals.SealEvent
import com.vitorpamplona.quartz.nip59Giftwrap.wraps.GiftWrapEvent
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `features/ratchet-tree-reference.md` end to end between two of our clients: the inviter stores the
 * encrypted tree, the Welcome names it, the joiner fetches, opens and joins with it.
 */
class MarmotRatchetTreeReferenceTest {
    private val nostrGroupId = "7".repeat(64)

    /** A Blossom stand-in: every upload lands at one root, served without authorization. */
    private class MemoryBlobs(
        var refuseUploads: Boolean = false,
    ) : RatchetTreeBlobs {
        val stored = mutableMapOf<String, ByteArray>()
        var uploads = 0
        var fetches = 0

        /** Runs once, inside the next upload: what lands while the inviter waits on the network. */
        var duringNextUpload: (suspend () -> Unit)? = null

        override suspend fun upload(
            blob: ByteArray,
            preferredServers: List<String>,
        ): List<String> {
            uploads++
            duringNextUpload?.let {
                duringNextUpload = null
                it()
            }
            if (refuseUploads) return emptyList()
            stored["$ROOT/${RatchetTreeBlob.hashOf(blob)}"] = blob
            return listOf("$ROOT/")
        }

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? {
            fetches++
            return stored[url]?.takeIf { it.size <= maxBytes }
        }

        companion object {
            const val ROOT = "https://blobs.invalid"
        }
    }

    private class Member(
        blobs: RatchetTreeBlobs?,
        policy: RatchetTreeSendPolicy = RatchetTreeSendPolicy.WHEN_SUPPORTED,
        suites: List<Int> = listOf(MlsCiphersuite.DEFAULT.id),
    ) {
        val signer = NostrSignerInternal(KeyPair())
        val manager =
            MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY).also {
                it.supportedCiphersuites = suites
                it.ratchetTreeBlobs = blobs
                it.ratchetTreeSendPolicy = policy
            }
        val pubKey get() = signer.pubKey
    }

    private suspend fun found(alice: Member) {
        alice.manager.createCurrentProfileGroup(nostrGroupId = nostrGroupId, relays = listOf("wss://relay.invalid"), profile = GroupProfileV1("trees", ""))
    }

    /** The tree reference in the Welcome to [to]: in a kind 444's tags, or inside a kind 442's payload. */
    private suspend fun treeReference(
        to: Member,
        wrap: GiftWrapEvent,
    ): RatchetTreeReference? {
        val seal = assertIs<SealEvent>(wrap.unwrapOrNull(to.signer))
        return to.manager.openWelcomeRumor(seal.unsealed(seal.unsealRumorThrowing(to.signer))).ratchetTree
    }

    @Test
    fun aKeyPackageListsTheMarkerOnlyWhenTheClientCanFetch() =
        runBlocking<Unit> {
            val with = Member(MemoryBlobs())
            val without = Member(null)
            assertTrue(MarmotCapabilities.joinsFromTreeReference(KeyPackageUtils.decodeKeyPackage(Base64.decode(with.manager.generateKeyPackageEvent(emptyList()).keyPackageBase64()))))
            assertFalse(MarmotCapabilities.joinsFromTreeReference(KeyPackageUtils.decodeKeyPackage(Base64.decode(without.manager.generateKeyPackageEvent(emptyList()).keyPackageBase64()))))
        }

    @Test
    fun aFoundingInviteAndALaterOneJoinByReference() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(server)
            val carol = Member(server)
            found(alice)

            val (founding, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertNull(founding)
            assertEquals(1, server.uploads)
            val reference = assertNotNull(treeReference(bob, welcomes.single().giftWrapEvent), "the Welcome names the tree")
            assertEquals(listOf("${MemoryBlobs.ROOT}/${reference.blobSha256}"), reference.usableBlossomUrls())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertEquals(1, server.fetches)
            assertEquals(alice.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))

            // An invite into the existing group: the Commit goes to members, the tree to Blossom.
            val (commit, later) = alice.manager.addMembers(nostrGroupId, listOf(carol.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertEquals(2, server.uploads)
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(assertNotNull(commit).signedEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(later.single().giftWrapEvent))
            assertEquals(
                setOf(alice.pubKey, bob.pubKey, carol.pubKey),
                carol.manager
                    .memberPubkeys(nostrGroupId)
                    .map { it.pubkey }
                    .toSet(),
            )

            // The group keeps working for the members who joined by reference: a path update from one
            // of them needs the whole tree.
            val update = carol.manager.selfUpdate(nostrGroupId, emptyList())
            assertIs<MarmotIngestResult.Commit>(alice.manager.ingest(update.signedEvent))
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(update.signedEvent))
            assertEquals(carol.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))
        }

    @Test
    fun anAddWhoseGroupMovesDuringTheUploadIsStagedAgainOnTheNewEpoch() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(server)
            val carol = Member(server)
            found(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))

            // Bob's Commit reaches alice while her tree upload for carol's Add is on the network.
            val bobsUpdate = bob.manager.selfUpdate(nostrGroupId, emptyList())
            server.duringNextUpload = { assertIs<MarmotIngestResult.Commit>(alice.manager.ingest(bobsUpdate.signedEvent)) }
            val (commit, later) = alice.manager.addMembers(nostrGroupId, listOf(carol.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertEquals(2 + 1, server.uploads, "the Add was staged and its tree uploaded again")
            // Her Commit follows bob's, so bob applies it as the next epoch, not as a competitor.
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(assertNotNull(commit).signedEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(later.single().giftWrapEvent))
            assertEquals(alice.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))
            assertEquals(alice.manager.groupEpoch(nostrGroupId), carol.manager.groupEpoch(nostrGroupId))
        }

    @Test
    fun aPostQuantumChatOfSixKeepsItsTreeInline() =
        runBlocking<Unit> {
            // A 0x0020 leaf carries an ML-DSA-44 key and signature, so this tree passes the binding's
            // 64 KiB suggestion at about four members; MDK's 1 MiB threshold keeps it inline.
            val server = MemoryBlobs()
            val pqSuites = listOf(MlsCiphersuite.DEFAULT.id, MlsCiphersuite.PQ.id)
            val alice = Member(server, RatchetTreeSendPolicy.WHEN_LARGE, pqSuites)
            alice.manager.createCurrentProfileGroup(
                nostrGroupId = nostrGroupId,
                relays = listOf("wss://relay.invalid"),
                profile = GroupProfileV1("trees", ""),
                ciphersuite = MlsCiphersuite.PQ,
            )
            repeat(5) {
                val invitee = Member(server, RatchetTreeSendPolicy.WHEN_LARGE, pqSuites)
                invitee.manager.generateKeyPackageEvent(relays = emptyList())
                val keyPackage = invitee.manager.generateKeyPackageEvent(relays = emptyList(), ciphersuite = MlsCiphersuite.PQ)
                val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(keyPackage), emptyList())
                assertNull(treeReference(invitee, welcomes.single().giftWrapEvent), "invite ${it + 1} carries its tree inline")
                assertIs<MarmotIngestResult.JoinedGroup>(invitee.manager.ingest(welcomes.single().giftWrapEvent))
            }
            assertEquals(0, server.uploads)
            assertEquals(6, alice.manager.memberPubkeys(nostrGroupId).size)
        }

    @Test
    fun anInviteeWithoutTheMarkerGetsAnInlineTree() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(null)
            found(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertEquals(0, server.uploads)
            assertNull(treeReference(bob, welcomes.single().giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
        }

    @Test
    fun aRefusedUploadFallsBackToAnInlineTree() =
        runBlocking<Unit> {
            val server = MemoryBlobs(refuseUploads = true)
            val alice = Member(server)
            val bob = Member(server)
            val carol = Member(server)
            found(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertEquals(1, server.uploads)
            assertNull(treeReference(bob, welcomes.single().giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))

            val epoch = alice.manager.groupEpoch(nostrGroupId)
            val (commit, later) = alice.manager.addMembers(nostrGroupId, listOf(carol.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertEquals(epoch!! + 1, alice.manager.groupEpoch(nostrGroupId), "one Commit, the inline one; the abandoned one was never published")
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(assertNotNull(commit).signedEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(later.single().giftWrapEvent))
        }

    @Test
    fun anUnavailableTreeLeavesTheKeyPackageForALaterDelivery() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(server)
            found(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            val held = server.stored.toMap()
            server.stored.clear()
            assertIs<MarmotIngestResult.Failure>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertFalse(bob.manager.isMember(nostrGroupId))
            // The host serves it again: the same delivery now joins, its KeyPackage still held.
            server.stored.putAll(held)
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
        }

    @Test
    fun aTamperedBlobIsRefused() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(server)
            found(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            val url = server.stored.keys.single()
            // Same hash slot, other bytes: the hash check drops them before any decryption.
            server.stored[url] =
                server.stored
                    .getValue(url)
                    .copyOf()
                    .also { it[30] = (it[30].toInt() xor 1).toByte() }
            assertIs<MarmotIngestResult.Failure>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertFalse(bob.manager.isMember(nostrGroupId))
        }
}
