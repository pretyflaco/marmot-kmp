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
package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.accountSync.InMemoryAccountSyncStore
import com.vitorpamplona.marmot.features.accountSync.SmallStateItem
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerSync
import com.vitorpamplona.quartz.nip57Zaps.ZapRequestEvent
import kotlinx.coroutines.runBlocking
import java.io.IOException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupOutboxTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private class FailOnceOutboxStore(
        private var persisted: ByteArray? = null,
    ) : DeviceGroupOutboxStore {
        var failNextLoad: Boolean = false
        var failNextSave: Boolean = false
        var failAllSaves: Boolean = false

        override suspend fun load(): DeviceGroupOutbox? {
            if (failNextLoad) {
                failNextLoad = false
                throw IOException("simulated read failure")
            }
            return persisted?.let(DeviceGroupOutbox::decode)
        }

        override suspend fun save(outbox: DeviceGroupOutbox) {
            if (failAllSaves) throw IOException("simulated persistent disk failure")
            if (failNextSave) {
                failNextSave = false
                throw IOException("simulated disk failure")
            }
            persisted = outbox.encode()
        }
    }

    /** Counts what it signs: every KeyPackage a device makes takes one signature of the account. */
    private class CountingSigner(
        private val inner: NostrSigner,
    ) : NostrSigner(inner.pubKey) {
        var signatures = 0

        override fun isWriteable() = inner.isWriteable()

        override suspend fun <T : Event> sign(
            createdAt: Long,
            kind: Int,
            tags: Array<Array<String>>,
            content: String,
        ): T {
            signatures++
            return inner.sign(createdAt, kind, tags, content)
        }

        override suspend fun nip04Encrypt(
            plaintext: String,
            toPublicKey: HexKey,
        ) = inner.nip04Encrypt(plaintext, toPublicKey)

        override suspend fun nip04Decrypt(
            ciphertext: String,
            fromPublicKey: HexKey,
        ) = inner.nip04Decrypt(ciphertext, fromPublicKey)

        override suspend fun nip44Encrypt(
            plaintext: String,
            toPublicKey: HexKey,
        ) = inner.nip44Encrypt(plaintext, toPublicKey)

        override suspend fun nip44Decrypt(
            ciphertext: String,
            fromPublicKey: HexKey,
        ) = inner.nip44Decrypt(ciphertext, fromPublicKey)

        override suspend fun decryptZapEvent(event: ZapRequestEvent) = inner.decryptZapEvent(event)

        override suspend fun deriveKey(nonce: HexKey) = inner.deriveKey(nonce)

        override suspend fun signPsbt(psbtHex: String) = inner.signPsbt(psbtHex)

        override fun hasForegroundSupport() = inner.hasForegroundSupport()
    }

    private inner class PersistentDevice(
        val keys: KeyPair,
        val stateStore: SnapshotStateStore = SnapshotStateStore(),
        val messageStore: SnapshotMessageStore = SnapshotMessageStore(),
        val bundleStore: SnapshotBundleStore = SnapshotBundleStore(),
        val trustStore: InMemoryDeviceGroupTrustStore = InMemoryDeviceGroupTrustStore(),
        val kpStore: PrivateKeyPackageStore = InMemoryPrivateKeyPackageStore(),
        val syncStore: InMemoryAccountSyncStore = InMemoryAccountSyncStore(),
        val workStore: DeviceGroupWorkStore = InMemoryDeviceGroupWorkStore(),
        val outboxStore: DeviceGroupOutboxStore = FailOnceOutboxStore(),
    ) {
        val signer = CountingSigner(NostrSignerInternal(keys))
        var manager = buildManager()
        val groups get() = manager.deviceGroups!!

        private fun buildManager() =
            MarmotManager(
                signer,
                stateStore,
                messageStore,
                bundleStore,
                publisher = ACCEPTING_RELAY,
                deviceGroupConfig =
                    MarmotDeviceGroupConfig(
                        trustStore = trustStore,
                        privateKeyPackageStore = kpStore,
                        relays = relays,
                        accountSyncStore = syncStore,
                        workStore = workStore,
                        outboxStore = outboxStore,
                    ),
            )

        suspend fun restart() {
            manager = buildManager()
            manager.restoreAll()
            manager.deviceGroups!!.start()
        }

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)
    }

    private suspend fun pair(
        a: PersistentDevice,
        b: PersistentDevice,
    ): Pair<ConfirmedLink, ByteArray> {
        val kp = b.manager.generateKeyPackageEvent(relays = emptyList())
        val kpBytes = Base64.decode(kp.content)
        val kpRef = KeyPackageUtils.decodeKeyPackage(kpBytes).reference().toHexKey()
        val account = b.signer.pubKey
        val newDevice = NewDevicePairing.start(account, kp.id, kpRef, now)
        val existing = ExistingDevicePairing(account, a.slot())
        existing.receive(newDevice.requestMessage, now, now)
        val answer = existing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kp.id, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(answer, now)).reveal
        existing.receive(reveal, now, now)
        val (groupId, key) = a.groups.confirmTarget()
        newDevice.receive(existing.confirmLink(newDevice.sessionId, groupId, key, now), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        b.groups.recordLink(linked.link, now)
        assertIs<ExistingDevicePairing.Event.Linked>(existing.receive(linked.confirm, now, now))
        return linked.link to kpBytes
    }

    private suspend fun linkedPair(outboxStoreB: DeviceGroupOutboxStore = FailOnceOutboxStore()): Pair<PersistentDevice, PersistentDevice> {
        val keys = KeyPair()
        val a = PersistentDevice(keys)
        val b = PersistentDevice(keys, outboxStore = outboxStoreB)
        a.groups.start()
        b.groups.start()
        val (link, kpBytes) = pair(a, b)
        val founding = a.groups.approve(link, kpBytes, b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return a to b
    }

    private suspend fun invite(to: PersistentDevice): MarmotManager.MemberInvite {
        val kp = to.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(to.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    @Test
    fun codecRoundTripsAndRejectsMalformedBytes() {
        val signer = NostrSignerSync(KeyPair())
        val ev1 =
            signer.signNormal<GroupEvent>(
                createdAt = now,
                kind = GroupEvent.KIND,
                tags = arrayOf(arrayOf("h", "11".repeat(32))),
                content = "payload-one",
            )
        val ev2 =
            signer.signNormal<GroupEvent>(
                createdAt = now + 1,
                kind = GroupEvent.KIND,
                tags = arrayOf(arrayOf("h", "22".repeat(32))),
                content = "payload-two",
            )
        val original =
            DeviceGroupOutbox(
                listOf(
                    OutboundGroupEvent(ev1, "11".repeat(32), "aa".repeat(32), epoch = null),
                    OutboundGroupEvent(ev2, "22".repeat(32), "bb".repeat(32), epoch = 7L),
                ),
            )

        val encoded = original.encode()
        val decoded = DeviceGroupOutbox.decode(encoded)
        assertEquals(2, decoded.events.size)
        assertEquals(ev1.toJson(), decoded.events[0].signedEvent.toJson())
        assertEquals("11".repeat(32), decoded.events[0].nostrGroupId)
        assertEquals("aa".repeat(32), decoded.events[0].marmotMessageId)
        assertNull(decoded.events[0].epoch)
        assertEquals(ev2.toJson(), decoded.events[1].signedEvent.toJson())
        assertEquals(7L, decoded.events[1].epoch)

        assertEquals(emptyList(), DeviceGroupOutbox.decode(DeviceGroupOutbox().encode()).events)

        val wrongVersion = encoded.copyOf().also { it[0] = 99 }
        assertFailsWith<IllegalArgumentException> { DeviceGroupOutbox.decode(wrongVersion) }
        assertFailsWith<IllegalArgumentException> { DeviceGroupOutbox.decode(encoded + byteArrayOf(0x01)) }
    }

    @Test
    fun peekIsNonDestructiveAndAckPersistsSelectiveRemovalAcrossRestart() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            // Trigger two persistent queued items on B without consuming them via drainOutbox():
            // 1) B rewinds the device group so small-state broadcast items queue, and
            // 2) C invites A+B to a non-admin chat and A leaves so B queues SelfRemove.
            val chat = "a1".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("Outbox Room", ""))
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))

            a.groups.changeSetting(chat, "pin", "true", now).forEach { b.manager.ingest(it.signedEvent) }
            b.groups.onDeviceGroupRewound(assertNotNull(b.groups.deviceGroupNostrId()), now)

            val firstPeek = b.groups.peekOutbox()
            assertEquals(1, firstPeek.size)
            val secondPeek = b.groups.peekOutbox()
            assertEquals(firstPeek.map { it.signedEvent.id }, secondPeek.map { it.signedEvent.id })

            // Enqueue a second event (decline SelfRemove on B when A leaves)
            a.groups.recordLeave(chat, now + 1).forEach { b.manager.ingest(it.signedEvent) }
            val both = b.groups.peekOutbox()
            assertEquals(2, both.size)
            assertEquals(firstPeek.single().signedEvent.id, both[0].signedEvent.id)

            // Ack only the first event, restart B, and confirm only the second survives byte-for-byte.
            val surviving = both[1]
            b.groups.ackOutbox(listOf(both[0].signedEvent.id))
            assertEquals(listOf(surviving.signedEvent.id), b.groups.peekOutbox().map { it.signedEvent.id })

            b.restart()
            val afterRestart = b.groups.peekOutbox()
            assertEquals(1, afterRestart.size)
            assertEquals(surviving.signedEvent.toJson(), afterRestart[0].signedEvent.toJson())
            assertEquals(surviving.marmotMessageId, afterRestart[0].marmotMessageId)
            assertEquals(surviving.nostrGroupId, afterRestart[0].nostrGroupId)

            // Deliver surviving SelfRemove to C cleanly and ack it.
            assertIs<MarmotIngestResult.ProposalStaged>(c.manager.ingest(afterRestart[0].signedEvent))
            b.groups.ackOutbox(listOf(afterRestart[0].signedEvent.id))
            assertTrue(b.groups.peekOutbox().isEmpty())
            b.restart()
            assertTrue(b.groups.peekOutbox().isEmpty())
        }

    @Test
    fun restartRecoversUnacknowledgedBroadcastAndKeyPackageResponses() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            b.groups.topUpSiblings(now).forEach { a.manager.ingest(it.signedEvent) }
            val chat = "b2".repeat(32)
            val created = a.groups.createChat(chat, relays, null, listOf(invite(c)), now)
            created.deviceGroupEvents.forEach { b.manager.ingest(it.signedEvent) }

            // Simulate B receiving A's broadcast request (`BROADCAST_REQUEST_KIND`) and crashing before peekOutbox.
            val startBroadcast = b.groups.broadcastDue(now, start = true)
            startBroadcast.forEach { a.manager.ingest(it.signedEvent) }
            val expectedBroadcastIds = a.groups.peekOutbox().map { it.signedEvent.toJson() }
            assertTrue(expectedBroadcastIds.isNotEmpty())

            // Also trigger a KeyPackage request to B and crash before B calls peekOutbox.
            val kpRequest = a.groups.requestKeyPackages(b.slot(), want = 3, now = now + 10)
            b.manager.ingest(kpRequest.signedEvent)
            val expectedHandoffJson = b.groups.peekOutbox().map { it.signedEvent.toJson() }
            assertEquals(1, expectedHandoffJson.size)

            a.restart()
            assertEquals(expectedBroadcastIds, a.groups.peekOutbox().map { it.signedEvent.toJson() })

            b.restart()
            assertEquals(expectedHandoffJson, b.groups.peekOutbox().map { it.signedEvent.toJson() })

            // Deliver B's surviving hand-off to A and ack it on B.
            val recoveredHandoff = b.groups.peekOutbox().single()
            a.manager.ingest(recoveredHandoff.signedEvent)
            b.groups.ackOutbox(listOf(recoveredHandoff.signedEvent.id))
            assertTrue(b.groups.peekOutbox().isEmpty())

            // Verify failure to persist outbox during onKeyPackageRequest does NOT mark the request answered.
            val answeredBefore = b.kpStore.load()!!.answeredRequests
            assertEquals(1, answeredBefore.size)
            val failB = b.outboxStore as FailOnceOutboxStore
            failB.failNextSave = true
            val kpRequest2 = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 20)
            assertFailsWith<IOException> { b.manager.ingest(kpRequest2.signedEvent) }
            assertTrue(b.groups.peekOutbox().isEmpty())
            assertEquals(answeredBefore, b.kpStore.load()!!.answeredRequests)
            // Retry succeeds once storage recovers.
            val kpRequest3 = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 21)
            b.manager.ingest(kpRequest3.signedEvent)
            assertEquals(1, b.groups.peekOutbox().size)
            assertEquals(
                answeredBefore.size + 1,
                b.kpStore
                    .load()!!
                    .answeredRequests.size,
            )

            // Verify legacy drainOutbox still clears synchronously for existing callers.
            @Suppress("DEPRECATION")
            val drained = a.groups.drainOutbox()
            assertContentEquals(expectedBroadcastIds, drained.map { it.signedEvent.toJson() })
            @Suppress("DEPRECATION")
            assertTrue(a.groups.drainOutbox().isEmpty())

            // Verify 8-arg deprecated config constructor still links cleanly for binary compatibility.
            @Suppress("DEPRECATION")
            val legacyCfg =
                MarmotDeviceGroupConfig(
                    InMemoryDeviceGroupTrustStore(),
                    InMemoryPrivateKeyPackageStore(),
                    relays,
                    InMemoryAccountSyncStore(),
                    null,
                    "client",
                    "JVM",
                    InMemoryDeviceGroupWorkStore(),
                )
            assertIs<InMemoryDeviceGroupOutboxStore>(legacyCfg.outboxStore)
        }

    @Test
    fun applyDeclineDoesNotDropLocalGroupIfOutboxSaveFails() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            val chat = "c3".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))

            val failStore = b.outboxStore as FailOnceOutboxStore
            failStore.failAllSaves = true

            // A declines -> B fails saving SelfRemove -> B MUST retain local MLS group state rather than losing it.
            val leaveUpdate = a.groups.recordLeave(chat, now + 1)
            leaveUpdate.forEach { b.manager.ingest(it.signedEvent) }

            assertTrue(
                b.manager.groupManager.isMember(chat),
                "MLS group state must remain intact when persisting the SelfRemove outbox entry fails",
            )
            assertTrue(b.groups.peekOutbox().isEmpty())

            // Once storage recovers and refresh() runs, SelfRemove persists and local group is removed cleanly.
            failStore.failAllSaves = false
            val mlsId =
                b.manager.groupManager
                    .getGroup(chat)!!
                    .groupId
                    .toHexKey()
            val gen = assertNotNull(b.groups.smallState().generations[mlsId])
            assertFalse((b.groups.smallState().held("$mlsId/invite/$gen") as SmallStateItem.Invite).accept)

            b.groups.refresh()
            assertTrue(b.groups.peekOutbox().isNotEmpty())
            assertTrue(b.manager.groupManager.getGroup(chat) == null)
        }

    @Test
    fun outboxRejectsOverflowPastMaxEventsWithoutEvictingUnackedEntries() =
        runBlocking<Unit> {
            val signer = NostrSignerSync(KeyPair())
            val excess =
                (0 until DeviceGroupOutbox.MAX_EVENTS + 1).map { i ->
                    val ev =
                        signer.signNormal<GroupEvent>(
                            createdAt = now + i,
                            kind = GroupEvent.KIND,
                            tags = arrayOf(arrayOf("h", "11".repeat(32))),
                            content = "payload-$i",
                        )
                    OutboundGroupEvent(ev, "11".repeat(32), i.toString().padStart(64, '0'), epoch = i.toLong())
                }
            assertFailsWith<IllegalArgumentException> { DeviceGroupOutbox(excess).encode() }

            // Craft an encoded payload containing MAX_EVENTS + 1 entries -> decode must reject, not truncate.
            val payloadWriter =
                TlsWriter().apply {
                    excess.forEach { entry ->
                        putOpaqueVarInt(entry.nostrGroupId.encodeToByteArray())
                        putOpaqueVarInt(entry.marmotMessageId.encodeToByteArray())
                        putOpaqueVarInt(entry.signedEvent.toJson().encodeToByteArray())
                        putUint8(1)
                        putUint64(entry.epoch!!)
                    }
                }
            val oversizedBytes =
                TlsWriter()
                    .apply {
                        putUint8(DeviceGroupOutbox.VERSION)
                        putOpaqueVarInt(payloadWriter.toByteArray())
                    }.toByteArray()
            assertFailsWith<IllegalArgumentException> { DeviceGroupOutbox.decode(oversizedBytes) }

            // Pre-fill store to MAX_EVENTS and verify another enqueue fails closed without dropping e0.
            val keys = KeyPair()
            val a = PersistentDevice(keys)
            val b = PersistentDevice(keys)
            a.groups.start()
            b.groups.start()
            val (link, kpBytes) = pair(a, b)
            val founding = a.groups.approve(link, kpBytes, b.slot(), "B", now)
            val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)

            val prefilled =
                (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                    val ev =
                        signer.signNormal<GroupEvent>(
                            createdAt = now + i,
                            kind = GroupEvent.KIND,
                            tags = arrayOf(arrayOf("h", assertNotNull(b.groups.deviceGroupNostrId()))),
                            content = "seed-$i",
                        )
                    OutboundGroupEvent(ev, assertNotNull(b.groups.deviceGroupNostrId()), "e$i", epoch = 1L)
                }
            b.outboxStore.save(DeviceGroupOutbox(prefilled))
            val bReloaded =
                PersistentDevice(
                    keys,
                    stateStore = b.stateStore,
                    messageStore = b.messageStore,
                    bundleStore = b.bundleStore,
                    trustStore = b.trustStore,
                    kpStore = b.kpStore,
                    syncStore = b.syncStore,
                    workStore = b.workStore,
                    outboxStore = b.outboxStore,
                )
            bReloaded.restart()
            val dgId = assertNotNull(b.groups.deviceGroupNostrId())
            val ratchetBefore = bReloaded.stateStore.loadSenderRatchet(dgId)?.copyOf()
            val stateBefore = bReloaded.stateStore.load(dgId)?.copyOf()
            val issuedBefore =
                bReloaded.kpStore
                    .load()
                    ?.issued
                    ?.size ?: 0

            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 501)
            // When full, ingest waits quietly without throwing, evicting e0, advancing the sender
            // ratchet, or persisting unused private KeyPackages: the request is durably deferred.
            assertIs<MarmotIngestResult.Ignored>(bReloaded.manager.ingest(kpReq.signedEvent))
            val peeked = bReloaded.groups.peekOutbox()
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, peeked.size)
            assertTrue(peeked.any { it.marmotMessageId == "e0" })
            assertContentEquals(ratchetBefore, bReloaded.stateStore.loadSenderRatchet(dgId))
            assertContentEquals(stateBefore, bReloaded.stateStore.load(dgId))
            assertEquals(
                issuedBefore,
                bReloaded.kpStore
                    .load()
                    ?.issued
                    ?.size ?: 0,
            )
            assertEquals(
                1,
                bReloaded.workStore
                    .load()
                    ?.pendingKeyPackageRequests
                    ?.size,
            )

            // Deferred request survives a cold restart while outbox is still full.
            bReloaded.restart()
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, bReloaded.groups.peekOutbox().size)
            assertEquals(
                1,
                bReloaded.workStore
                    .load()
                    ?.pendingKeyPackageRequests
                    ?.size,
            )

            // Free one outbox slot -> ackOutbox immediately drains the original deferred request without requiring refresh().
            bReloaded.groups.ackOutbox(listOf(peeked.first().signedEvent.id))
            val afterRefresh = bReloaded.groups.peekOutbox()
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, afterRefresh.size)
            assertTrue(
                bReloaded.workStore
                    .load()
                    ?.pendingKeyPackageRequests
                    .isNullOrEmpty(),
            )
            val heldBefore =
                a.kpStore
                    .load()
                    ?.held
                    ?.size ?: 0
            a.manager.ingest(afterRefresh.last().signedEvent)
            assertTrue(
                a.kpStore
                    .load()!!
                    .held.size > heldBefore,
            )
        }

    @Test
    fun coldRestartReconcilesFailedDeclineWithoutCallingRefresh() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            val chat = "e5".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))

            val failStore = b.outboxStore as FailOnceOutboxStore
            failStore.failAllSaves = true
            a.groups.recordLeave(chat, now + 1).forEach { b.manager.ingest(it.signedEvent) }
            assertTrue(b.manager.groupManager.isMember(chat))
            assertTrue(b.groups.peekOutbox().isEmpty())

            // Storage recovers and device performs a quiet cold restart without manual refresh() or inbound traffic.
            failStore.failAllSaves = false
            b.restart()

            val recoveredOutbox = b.groups.peekOutbox()
            assertEquals(listOf(chat), recoveredOutbox.map { it.nostrGroupId })
            assertNull(b.manager.groupManager.getGroup(chat))
            assertIs<MarmotIngestResult.ProposalStaged>(c.manager.ingest(recoveredOutbox.single().signedEvent))
        }

    @Test
    fun loadFailureDoesNotMarkOutboxLoadedOrOverwriteDurableEntries() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 10)
            b.manager.ingest(kpReq.signedEvent)
            val originalJson =
                b.groups
                    .peekOutbox()
                    .single()
                    .signedEvent
                    .toJson()

            val store = b.outboxStore as FailOnceOutboxStore
            val restarted =
                PersistentDevice(
                    b.keys,
                    stateStore = b.stateStore,
                    messageStore = b.messageStore,
                    bundleStore = b.bundleStore,
                    trustStore = b.trustStore,
                    kpStore = b.kpStore,
                    syncStore = b.syncStore,
                    workStore = b.workStore,
                    outboxStore = store,
                )
            restarted.manager.restoreAll()
            store.failNextLoad = true
            assertFailsWith<IOException> { restarted.groups.start() }

            // Even if a subsequent call arrives while load fails, the durable store stays intact.
            store.failNextLoad = true
            val kpReq2 = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 20)
            assertFailsWith<IOException> { restarted.manager.ingest(kpReq2.signedEvent) }

            // Once load succeeds, the original persisted event recovers cleanly.
            val recovered = restarted.groups.peekOutbox()
            assertEquals(listOf(originalJson), recovered.map { it.signedEvent.toJson() })
        }

    @Test
    fun resetLocalCopyTwiceAndAfterFailedSavePreservesPendingChatSelfRemove() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            val chat = "d4".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))

            // Queue one device-group entry AND one ordinary-chat SelfRemove on B.
            val dgId = assertNotNull(b.groups.deviceGroupNostrId())
            a.groups.changeSetting(chat, "pin", "true", now).forEach { b.manager.ingest(it.signedEvent) }
            b.groups.onDeviceGroupRewound(dgId, now)
            a.groups.recordLeave(chat, now + 1).forEach { b.manager.ingest(it.signedEvent) }
            val beforeReset = b.groups.peekOutbox()
            assertTrue(beforeReset.any { it.nostrGroupId == dgId })
            assertTrue(beforeReset.any { it.nostrGroupId == chat })

            // Simulated save failure during first reset keeps trust intact so retry filters dgId and preserves chat SelfRemove.
            (b.outboxStore as FailOnceOutboxStore).failNextSave = true
            assertFailsWith<IOException> { b.groups.resetLocalCopy() }
            b.groups.resetLocalCopy()
            val afterFirstReset = b.groups.peekOutbox()
            assertFalse(afterFirstReset.any { it.nostrGroupId == dgId })
            assertEquals(listOf(chat), afterFirstReset.map { it.nostrGroupId })

            // Second reset (when trustedNostrGroupId is already null) must still keep the pending chat SelfRemove.
            b.groups.resetLocalCopy()
            val afterSecondReset = b.groups.peekOutbox()
            assertEquals(afterFirstReset.map { it.signedEvent.toJson() }, afterSecondReset.map { it.signedEvent.toJson() })

            b.restart()
            val afterRestart = b.groups.peekOutbox()
            assertEquals(afterFirstReset.map { it.signedEvent.toJson() }, afterRestart.map { it.signedEvent.toJson() })
            assertIs<MarmotIngestResult.ProposalStaged>(c.manager.ingest(afterRestart.single().signedEvent))
        }

    private class FailOnAnsweredKeyPackageStore(
        private val inner: InMemoryPrivateKeyPackageStore = InMemoryPrivateKeyPackageStore(),
    ) : PrivateKeyPackageStore by inner {
        var failOnAnswered: Boolean = false

        override suspend fun save(keyPackages: PrivateKeyPackages) {
            if (failOnAnswered && keyPackages.answeredRequests.isNotEmpty()) {
                failOnAnswered = false
                throw IOException("simulated failure marking request answered")
            }
            inner.save(keyPackages)
        }
    }

    @Test
    fun issuedPrivateKeyPackagesPersistBeforeHandoffEntersOutboxAndCompleteWelcomeAfterRestart() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val kpStoreB = FailOnAnsweredKeyPackageStore()
            val a = PersistentDevice(keys)
            val b = PersistentDevice(keys, kpStore = kpStoreB)
            val c = PersistentDevice(KeyPair())
            a.groups.start()
            b.groups.start()
            c.groups.start()
            val (link, kpBytes) = pair(a, b)
            val founding = a.groups.approve(link, kpBytes, b.slot(), "B", now)
            val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)

            // C creates a chat with A so A has a chat to add B into once B hands off private KeyPackages.
            val chat = "f6".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, invites) = c.manager.addMemberInvites(chat, listOf(invite(a)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(invites.single().giftWrapEvent))

            // Simulate failure after outbox enqueue but when marking answeredRequests in keyPackageStore.
            kpStoreB.failOnAnswered = true
            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 10)
            assertFailsWith<IOException> { b.manager.ingest(kpReq.signedEvent) }
            assertEquals(2, kpStoreB.load()!!.issued.size, "issued private KeyPackages must be durable before handoff")
            assertEquals(1, b.groups.peekOutbox().size)

            // Cold restart recovers both the outbox handoff and matching local private bundles -> sibling Welcome succeeds.
            b.restart()
            val recoveredHandoff = b.groups.peekOutbox().single()
            a.manager.ingest(recoveredHandoff.signedEvent)
            val adds = a.groups.addNewDeviceToChats(b.slot(), now + 20)
            assertEquals(1, adds.size)
            adds.single().deviceGroupEvents.forEach { b.manager.ingest(it.signedEvent) }
            assertTrue(b.manager.groupManager.isMember(chat))
        }

    @Test
    fun aFullOutboxDoesNotAbortConvergenceSettlementOfARewoundDeviceGroup() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            // Both devices hold a small-state item, so whichever branch loses owes it again on rewind.
            val chat = "f6".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("Full Outbox Room", ""))
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))
            a.groups.changeSetting(chat, "pin", "true", now).forEach { b.manager.ingest(it.signedEvent) }

            // The host never acknowledged anything: both outboxes are at capacity.
            val deviceGroup = assertNotNull(a.groups.deviceGroupNostrId())
            val signer = NostrSignerSync(KeyPair())
            for ((d, dev) in listOf(a, b).withIndex()) {
                val filler =
                    (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                        val ev =
                            signer.signNormal<GroupEvent>(
                                createdAt = now + i,
                                kind = GroupEvent.KIND,
                                tags = arrayOf(arrayOf("h", deviceGroup)),
                                content = "unacked-$d-$i",
                            )
                        OutboundGroupEvent(ev, deviceGroup, "f$d-$i", epoch = 1L)
                    }
                dev.outboxStore.save(DeviceGroupOutbox(filler))
                dev.restart()
                assertEquals(DeviceGroupOutbox.MAX_EVENTS, dev.groups.peekOutbox().size)
            }

            // Both devices commit from the same epoch, so settlement rewinds one of them.
            val fromA = assertNotNull(a.groups.applyStaged(a.groups.stageAnnouncement("a1".repeat(32))).event)
            val fromB = assertNotNull(b.groups.applyStaged(b.groups.stageAnnouncement("b1".repeat(32))).event)
            a.manager.ingest(fromB.signedEvent)
            b.manager.ingest(fromA.signedEvent)
            a.manager.driveConvergenceToSettlement(pollMs = 1)
            b.manager.driveConvergenceToSettlement(pollMs = 1)

            // The rewound device could not queue what it owes, but settlement still finished on both.
            assertTrue(
                a.manager.inboundProcessor
                    .openConvergencePasses()
                    .isEmpty(),
            )
            assertTrue(
                b.manager.inboundProcessor
                    .openConvergencePasses()
                    .isEmpty(),
            )
            val ga = assertNotNull(a.manager.groupManager.getGroup(deviceGroup))
            val gb = assertNotNull(b.manager.groupManager.getGroup(deviceGroup))
            assertEquals(ga.epoch, gb.epoch)
            assertContentEquals(ga.epochAuthenticator, gb.epochAuthenticator)
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, a.groups.peekOutbox().size)
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, b.groups.peekOutbox().size)

            // The rewound device recorded rewindBroadcastPending in DeviceGroupWork; surviving a
            // cold restart and freeing room via ackOutbox automatically drains the owed broadcast.
            val rewound = listOf(a, b).single { it.workStore.load()?.rewindBroadcastPending == true }
            rewound.restart()
            assertTrue(rewound.workStore.load()?.rewindBroadcastPending == true)
            rewound.groups.ackOutbox(rewound.groups.peekOutbox().map { it.signedEvent.id })
            assertFalse(rewound.workStore.load()?.rewindBroadcastPending == true)
            assertTrue(rewound.groups.peekOutbox().isNotEmpty(), "deferred rewind small-state broadcast must drain once room opens")
        }

    @Test
    fun deferredBroadcastRequestAndCoalescedKeyPackageRequestsDrainAfterAckAndRestart() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            // Give B a small-state item so a broadcast request from A has updates to answer with.
            val chat = "a9".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("Coalesce Room", ""))
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))
            b.groups.changeSetting(chat, "mute", "true", now)

            // Pre-fill B's outbox to MAX_EVENTS.
            val dgId = assertNotNull(b.groups.deviceGroupNostrId())
            val fillerSigner = NostrSignerSync(KeyPair())
            val filler =
                (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                    val ev =
                        fillerSigner.signNormal<GroupEvent>(
                            createdAt = now + i,
                            kind = GroupEvent.KIND,
                            tags = arrayOf(arrayOf("h", dgId)),
                            content = "full-$i",
                        )
                    OutboundGroupEvent(ev, dgId, "full-$i", epoch = 1L)
                }
            b.outboxStore.save(DeviceGroupOutbox(filler))
            b.restart()

            // Send a broadcast request AND two KeyPackage requests for the same (sender, suite).
            val startBroadcast = a.groups.broadcastDue(now + 10, start = true)
            startBroadcast.forEach { assertIs<MarmotIngestResult.Ignored>(b.manager.ingest(it.signedEvent)) }
            val kpReq1 = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 20)
            val kpReq2 = a.groups.requestKeyPackages(b.slot(), want = 3, now = now + 21)
            assertIs<MarmotIngestResult.Ignored>(b.manager.ingest(kpReq1.signedEvent))
            assertIs<MarmotIngestResult.Ignored>(b.manager.ingest(kpReq2.signedEvent))

            val deferredWork = assertNotNull(b.workStore.load())
            assertTrue(deferredWork.broadcastRequestPending)
            assertEquals(1, deferredWork.pendingKeyPackageRequests.size, "requests for same (sender, suite) coalesce")
            assertEquals(3, deferredWork.pendingKeyPackageRequests.single().want)

            // Cold restart while full preserves deferred work; freeing room via ackOutbox drains both immediately.
            b.restart()
            assertTrue(b.workStore.load()?.broadcastRequestPending == true)
            assertEquals(
                1,
                b.workStore
                    .load()
                    ?.pendingKeyPackageRequests
                    ?.size,
            )
            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            val drainedWork = assertNotNull(b.workStore.load())
            assertFalse(drainedWork.broadcastRequestPending)
            assertTrue(drainedWork.pendingKeyPackageRequests.isEmpty())

            val queued = b.groups.peekOutbox()
            assertEquals(2, queued.size, "small-state update + coalesced 3-KP handoff")
            val heldBefore = a.groups.heldFrom(b.slot(), now + 30)
            queued.forEach { a.manager.ingest(it.signedEvent) }
            assertEquals(heldBefore + 3, a.groups.heldFrom(b.slot(), now + 30))
            val mlsId =
                a.manager.groupManager
                    .getGroup(chat)!!
                    .groupId
                    .toHexKey()
            assertNotNull(a.groups.smallState().held("$mlsId/mute"))
        }

    private class FailOnceWorkStore(
        private var persisted: ByteArray? = null,
    ) : DeviceGroupWorkStore {
        var failNextSave: Boolean = false

        override suspend fun load(): DeviceGroupWork? = persisted?.let(DeviceGroupWork::decode)

        override suspend fun save(work: DeviceGroupWork) {
            if (failNextSave) {
                failNextSave = false
                throw IOException("simulated work store write failure")
            }
            persisted = work.encode()
        }
    }

    @Test
    fun deferralPropagatesWorkStoreSaveFailureWithoutLeavingRamOnlyDebt() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val workStoreB = FailOnceWorkStore()
            val a = PersistentDevice(keys)
            val b = PersistentDevice(keys, workStore = workStoreB)
            val c = PersistentDevice(KeyPair())
            a.groups.start()
            b.groups.start()
            c.groups.start()
            val (link, kpBytes) = pair(a, b)
            val founding = a.groups.approve(link, kpBytes, b.slot(), "B", now)
            val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)

            val chat = "c9".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))
            b.groups.changeSetting(chat, "pin", "true", now)

            // Pre-fill B's outbox to MAX_EVENTS.
            val dgId = assertNotNull(b.groups.deviceGroupNostrId())
            val fillerSigner = NostrSignerSync(KeyPair())
            val filler =
                (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                    val ev =
                        fillerSigner.signNormal<GroupEvent>(
                            createdAt = now + i,
                            kind = GroupEvent.KIND,
                            tags = arrayOf(arrayOf("h", dgId)),
                            content = "fill-$i",
                        )
                    OutboundGroupEvent(ev, dgId, "fill-$i", epoch = 1L)
                }
            b.outboxStore.save(DeviceGroupOutbox(filler))
            b.restart()

            // A failing workStore.save during deferral MUST propagate IOException and roll back RAM state.
            workStoreB.failNextSave = true
            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 10)
            assertFailsWith<IOException> { b.manager.ingest(kpReq.signedEvent) }
            assertTrue(workStoreB.load()?.pendingKeyPackageRequests.isNullOrEmpty())

            workStoreB.failNextSave = true
            assertFailsWith<IOException> { b.groups.onDeviceGroupRewound(dgId, now + 11) }
            assertFalse(workStoreB.load()?.rewindBroadcastPending == true)

            // Once workStore recovers, deferral persists durably and survives a cold restart.
            b.groups.onDeviceGroupRewound(dgId, now + 12)
            assertTrue(workStoreB.load()?.rewindBroadcastPending == true)
            b.restart()
            assertTrue(workStoreB.load()?.rewindBroadcastPending == true)
            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            assertFalse(workStoreB.load()?.rewindBroadcastPending == true)
            assertTrue(b.groups.peekOutbox().isNotEmpty())
        }

    @Test
    fun resetLocalCopyClearsDeferredOutboxWork() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = PersistentDevice(KeyPair())
            c.groups.start()

            val chat = "b9".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))
            b.groups.changeSetting(chat, "pin", "true", now)

            val dgId = assertNotNull(b.groups.deviceGroupNostrId())
            val fillerSigner = NostrSignerSync(KeyPair())
            val filler =
                (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                    val ev =
                        fillerSigner.signNormal<GroupEvent>(
                            createdAt = now + i,
                            kind = GroupEvent.KIND,
                            tags = arrayOf(arrayOf("h", dgId)),
                            content = "fill-$i",
                        )
                    OutboundGroupEvent(ev, dgId, "fill-$i", epoch = 1L)
                }
            b.outboxStore.save(DeviceGroupOutbox(filler))
            b.restart()

            b.groups.onDeviceGroupRewound(dgId, now + 10)
            b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 11).signedEvent)
            assertTrue(b.workStore.load()?.rewindBroadcastPending == true)
            assertEquals(
                1,
                b.workStore
                    .load()
                    ?.pendingKeyPackageRequests
                    ?.size,
            )

            b.groups.resetLocalCopy()
            val cleared = assertNotNull(b.workStore.load())
            assertFalse(cleared.rewindBroadcastPending)
            assertFalse(cleared.broadcastRequestPending)
            assertTrue(cleared.pendingKeyPackageRequests.isEmpty())
        }

    /** A disk with room to shrink a record but not to grow one: acknowledging works, queuing does not. */
    private class NearlyFullOutboxStore(
        private val beforeSave: suspend (DeviceGroupOutbox) -> Unit = {},
    ) : DeviceGroupOutboxStore {
        private var saved = DeviceGroupOutbox()
        var diskFull = false

        override suspend fun load(): DeviceGroupOutbox = saved

        override suspend fun save(outbox: DeviceGroupOutbox) {
            if (diskFull && outbox.events.size > saved.events.size) throw IOException("simulated full disk")
            beforeSave(outbox)
            saved = outbox
        }
    }

    private fun fullOutbox(nostrGroupId: String): DeviceGroupOutbox {
        val signer = NostrSignerSync(KeyPair())
        return DeviceGroupOutbox(
            (0 until DeviceGroupOutbox.MAX_EVENTS).map { i ->
                val event = signer.signNormal<GroupEvent>(createdAt = now + i, kind = GroupEvent.KIND, tags = arrayOf(arrayOf("h", nostrGroupId)), content = "unacked-$i")
                OutboundGroupEvent(event, nostrGroupId, "unacked-$i", epoch = 1L)
            },
        )
    }

    /** Two linked devices, the second over [outboxStore], which already holds as many events as fit. */
    private suspend fun linkedPairWithFullOutbox(outboxStore: DeviceGroupOutboxStore): Pair<PersistentDevice, PersistentDevice> {
        val (a, b) = linkedPair(outboxStore)
        outboxStore.save(fullOutbox(assertNotNull(b.groups.deviceGroupNostrId())))
        b.restart()
        return a to b
    }

    private suspend fun PersistentDevice.issued() =
        kpStore
            .load()
            ?.issued
            .orEmpty()
            .map { it.ref }

    private suspend fun PersistentDevice.pendingRequests() = workStore.load()?.pendingKeyPackageRequests.orEmpty()

    @Test
    fun aDeferredKeyPackageRequestSurvivesRepeatedOutboxFailuresWithoutIssuingMore() =
        runBlocking<Unit> {
            val store = NearlyFullOutboxStore()
            val (a, b) = linkedPairWithFullOutbox(store)
            b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 100, now = now + 1).signedEvent)
            assertEquals(1, b.pendingRequests().size)

            // Every attempt to queue the hand-off fails. Four of them would have used up the 300 a sibling may hold.
            store.diskFull = true
            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            val issued = b.issued()
            assertEquals(100, issued.size)
            repeat(4) { b.groups.refresh() }
            assertEquals(issued, b.issued())
            assertEquals(1, b.pendingRequests().size)
            assertTrue(b.groups.peekOutbox().isEmpty())

            // The disk recovers: the sibling gets exactly the KeyPackages issued for it.
            store.diskFull = false
            b.groups.refresh()
            assertEquals(issued, b.issued())
            assertTrue(b.pendingRequests().isEmpty())
            b.groups.peekOutbox().forEach { a.manager.ingest(it.signedEvent) }
            assertEquals(issued.toSet(), assertNotNull(a.kpStore.load()).held.mapTo(HashSet()) { it.ref })
        }

    @Test
    fun aRequestWhoseAnswerCouldNotBeQueuedIsAnsweredWithTheSameKeyPackagesNextTime() =
        runBlocking<Unit> {
            val store = NearlyFullOutboxStore()
            val (a, b) = linkedPair(store)
            store.diskFull = true
            assertFailsWith<IOException> { b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 3, now = now + 1).signedEvent) }
            val issued = b.issued()
            assertEquals(3, issued.size)

            // The sibling asks again, for more: the three it never got, and two new ones.
            store.diskFull = false
            b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 5, now = now + 2).signedEvent)
            assertEquals(5, b.issued().size)
            assertTrue(b.issued().containsAll(issued))
            b.groups.peekOutbox().forEach { a.manager.ingest(it.signedEvent) }
            assertEquals(5, a.groups.heldFrom(b.slot(), now + 3))

            // What was handed over is never handed over again.
            b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 4).signedEvent)
            assertEquals(6, b.issued().size)
        }

    @Test
    fun aDeferredRequestThatDoesNotFitGeneratesItsKeyPackagesOnlyOnce() =
        runBlocking<Unit> {
            val (a, b) = linkedPairWithFullOutbox(NearlyFullOutboxStore())
            b.manager.ingest(a.groups.requestKeyPackages(b.slot(), want = 100, now = now + 1).signedEvent)

            // One free place, and the hand-offs need more. Each KeyPackage made takes a signature of the account.
            b.groups.ackOutbox(
                listOf(
                    b.groups
                        .peekOutbox()
                        .first()
                        .signedEvent.id,
                ),
            )
            val signed = b.signer.signatures
            assertTrue(signed >= 100, "the probe counts KeyPackages: $signed")
            repeat(3) { b.groups.refresh() }
            assertEquals(signed, b.signer.signatures)
            assertEquals(1, b.pendingRequests().size)

            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            assertTrue(b.pendingRequests().isEmpty())
            assertEquals(100, b.issued().size)
        }

    @Test
    fun aSettingChangedWhileADeferredBroadcastIsQueuedIsKept() =
        runBlocking<Unit> {
            var onSave: suspend (DeviceGroupOutbox) -> Unit = {}
            val store = NearlyFullOutboxStore { onSave(it) }
            val (a, b) = linkedPair(store)
            val c = PersistentDevice(KeyPair())
            c.groups.start()
            val chat = "d9".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[0].giftWrapEvent))
            b.groups.changeSetting(chat, "pin", "true", now)
            store.save(fullOutbox(assertNotNull(b.groups.deviceGroupNostrId())))
            b.restart()
            a.groups.broadcastDue(now + 10, start = true).forEach { b.manager.ingest(it.signedEvent) }
            assertTrue(assertNotNull(b.workStore.load()).broadcastRequestPending)

            // The user mutes the chat while the deferred broadcast is being written to the outbox.
            var notified = 0
            b.groups.onOutboxUpdated = { notified++ }
            onSave = { if (it.events.isNotEmpty()) b.groups.changeSetting(chat, "mute", "true", now + 11) }
            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            assertFalse(assertNotNull(b.workStore.load()).broadcastRequestPending)
            assertEquals(1, notified, "an acknowledgement that queues deferred work wakes the host")

            val mlsId =
                b.manager.groupManager
                    .getGroup(chat)!!
                    .groupId
                    .toHexKey()
            assertNotNull(b.groups.smallState().held("$mlsId/mute"))
        }
}
