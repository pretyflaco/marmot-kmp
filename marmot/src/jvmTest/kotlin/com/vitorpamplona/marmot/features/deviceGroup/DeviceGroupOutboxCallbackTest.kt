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

import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.accountSync.InMemoryAccountSyncStore
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupOutboxCallbackTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private class FailControlOutboxStore(
        private var persisted: ByteArray? = null,
    ) : DeviceGroupOutboxStore {
        var failNextSave: Boolean = false
        var failAllSaves: Boolean = false

        override suspend fun load(): DeviceGroupOutbox? = persisted?.let(DeviceGroupOutbox::decode)

        override suspend fun save(outbox: DeviceGroupOutbox) {
            if (failAllSaves) throw IOException("simulated persistent disk failure")
            if (failNextSave) {
                failNextSave = false
                throw IOException("simulated disk failure")
            }
            persisted = outbox.encode()
        }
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

    private inner class Device(
        val keys: KeyPair,
        val stateStore: SnapshotStateStore = SnapshotStateStore(),
        val messageStore: SnapshotMessageStore = SnapshotMessageStore(),
        val bundleStore: SnapshotBundleStore = SnapshotBundleStore(),
        val trustStore: InMemoryDeviceGroupTrustStore = InMemoryDeviceGroupTrustStore(),
        val kpStore: PrivateKeyPackageStore = InMemoryPrivateKeyPackageStore(),
        val syncStore: InMemoryAccountSyncStore = InMemoryAccountSyncStore(),
        val workStore: InMemoryDeviceGroupWorkStore = InMemoryDeviceGroupWorkStore(),
        val outboxStore: DeviceGroupOutboxStore = FailControlOutboxStore(),
        val scope: CoroutineScope? = null,
        var onOutboxUpdated: (() -> Unit)? = null,
    ) {
        val signer = NostrSignerInternal(keys)
        var manager = buildManager()
        val groups get() = manager.deviceGroups!!

        private fun buildManager() =
            MarmotManager(
                signer,
                stateStore,
                messageStore,
                bundleStore,
                publisher = ACCEPTING_RELAY,
                scope = scope,
                deviceGroupConfig =
                    MarmotDeviceGroupConfig(
                        trustStore = trustStore,
                        privateKeyPackageStore = kpStore,
                        relays = relays,
                        accountSyncStore = syncStore,
                        workStore = workStore,
                        outboxStore = outboxStore,
                    ).withOnOutboxUpdated { onOutboxUpdated?.invoke() },
            )

        suspend fun restart() {
            manager = buildManager()
            manager.restoreAll()
            manager.deviceGroups!!.start()
        }

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)
    }

    private suspend fun pair(
        a: Device,
        b: Device,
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

    private suspend fun linkedPair(
        a: Device,
        b: Device,
    ) {
        a.groups.start()
        b.groups.start()
        val (link, kpBytes) = pair(a, b)
        val founding = a.groups.approve(link, kpBytes, b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
    }

    private suspend fun invite(to: Device): MarmotManager.MemberInvite {
        val kp = to.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(to.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    @Test
    fun callbackFiresOutsideLockOnInboundAppEventAndAllowsReenteringPeekOutbox() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            linkedPair(a, b)

            val calls = AtomicInteger(0)
            var peekedCount = -1
            b.onOutboxUpdated = {
                calls.incrementAndGet()
                // Re-entering peekOutbox() directly inside the callback must not deadlock lock.
                peekedCount = runBlocking { b.groups.peekOutbox().size }
            }

            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 10)
            b.manager.ingest(kpReq.signedEvent)

            assertEquals(1, calls.get())
            assertEquals(1, peekedCount)
        }

    @Test
    fun callbackFiresWhenBackgroundConvergenceSettlementRewindsDeviceGroup() =
        runBlocking<Unit> {
            val settlerScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val keys = KeyPair()
                val a = Device(keys, scope = settlerScope)
                val b = Device(keys, scope = settlerScope)
                val c = Device(KeyPair())
                c.groups.start()
                linkedPair(a, b)

                val chat = "c1".repeat(32)
                c.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("Rewind Room", ""))
                val (_, welcomes) = c.manager.addMemberInvites(chat, listOf(invite(a), invite(b)), emptyList())
                assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes[0].giftWrapEvent))
                assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes[1].giftWrapEvent))
                a.groups.changeSetting(chat, "pin", "true", now).forEach { b.manager.ingest(it.signedEvent) }

                val notified = CompletableDeferred<Device>()
                a.onOutboxUpdated = { notified.complete(a) }
                b.onOutboxUpdated = { notified.complete(b) }

                // Fork the device group from the same epoch; background settler resolves it and rewinds one side.
                val fromA = assertNotNull(a.groups.applyStaged(a.groups.stageAnnouncement("a1".repeat(32))).event)
                val fromB = assertNotNull(b.groups.applyStaged(b.groups.stageAnnouncement("b1".repeat(32))).event)
                a.manager.ingest(fromB.signedEvent)
                b.manager.ingest(fromA.signedEvent)

                val rewound = withTimeout(10_000) { notified.await() }
                assertTrue(rewound.groups.peekOutbox().isNotEmpty())
            } finally {
                settlerScope.cancel()
            }
        }

    @Test
    fun callbackFiresOnRefreshRestartWithPersistedOutboxAndChatAdmissionDecline() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val c = Device(KeyPair())
            c.groups.start()
            linkedPair(a, b)

            val chat1 = "c2".repeat(32)
            c.manager.createCurrentProfileGroup(chat1, relays, null)
            val (_, welcomes1) = c.manager.addMemberInvites(chat1, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes1[0].giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes1[1].giftWrapEvent))

            val failStore = b.outboxStore as FailControlOutboxStore
            failStore.failAllSaves = true
            val calls = AtomicInteger(0)
            b.onOutboxUpdated = { calls.incrementAndGet() }

            a.groups.recordLeave(chat1, now + 1).forEach { b.manager.ingest(it.signedEvent) }
            assertEquals(0, calls.get(), "failed outbox save must not fire callback")

            // 1. Direct refresh() after storage recovery reconciles pending decline and fires callback.
            failStore.failAllSaves = false
            b.groups.refresh()
            assertEquals(1, calls.get())
            assertEquals(listOf(chat1), b.groups.peekOutbox().map { it.nostrGroupId })

            // 2. Cold restart while unacknowledged entries are still in outboxStore wakes flusher via start().
            b.restart()
            assertEquals(2, calls.get())
            b.groups.ackOutbox(b.groups.peekOutbox().map { it.signedEvent.id })
            assertTrue(b.groups.peekOutbox().isEmpty())

            // 3. Chat admission (onChatAdmitted) after a decline is already held fires callback on SelfRemove.
            val chat2 = "c3".repeat(32)
            c.manager.createCurrentProfileGroup(chat2, relays, null)
            val (_, welcomes2) = c.manager.addMemberInvites(chat2, listOf(invite(a), invite(b)), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(a.manager.ingest(welcomes2[0].giftWrapEvent))
            a.groups.recordLeave(chat2, now + 2).forEach { b.manager.ingest(it.signedEvent) }
            assertEquals(2, calls.get(), "B has not joined chat2 yet")
            // Now B joins chat2 -> onChatAdmitted applies the pre-existing decline and fires callback.
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcomes2[1].giftWrapEvent))
            assertEquals(3, calls.get())
            assertEquals(listOf(chat2), b.groups.peekOutbox().map { it.nostrGroupId })
        }

    @Test
    fun callbackStillFiresIfPostEnqueueSaveFailsAndDoesNotFireOnOutboxSaveFailure() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val kpStoreB = FailOnAnsweredKeyPackageStore()
            val a = Device(keys)
            val b = Device(keys, kpStore = kpStoreB)
            linkedPair(a, b)

            val calls = AtomicInteger(0)
            b.onOutboxUpdated = { calls.incrementAndGet() }

            // 1. Outbox save fails -> nothing durably enqueued -> callback must NOT fire.
            val failStore = b.outboxStore as FailControlOutboxStore
            failStore.failNextSave = true
            val kpReq1 = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 10)
            assertFailsWith<IOException> { b.manager.ingest(kpReq1.signedEvent) }
            assertEquals(0, calls.get())
            assertTrue(b.groups.peekOutbox().isEmpty())

            // 2. Outbox save succeeds, then marking answeredRequests throws -> callback MUST still fire.
            kpStoreB.failOnAnswered = true
            val kpReq2 = a.groups.requestKeyPackages(b.slot(), want = 2, now = now + 20)
            assertFailsWith<IOException> { b.manager.ingest(kpReq2.signedEvent) }
            assertEquals(1, calls.get())
            assertEquals(1, b.groups.peekOutbox().size)
        }

    @Test
    fun callbackExceptionIsCaughtWithoutAbortingIngest() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            linkedPair(a, b)

            val calls = AtomicInteger(0)
            b.groups.onOutboxUpdated = {
                calls.incrementAndGet()
                throw RuntimeException("simulated host callback crash")
            }

            // Callback exception must be caught and logged without aborting ingest.
            val kpReq = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 10)
            assertIs<MarmotIngestResult.Ignored>(b.manager.ingest(kpReq.signedEvent))
            assertEquals(1, calls.get())
            assertEquals(1, b.groups.peekOutbox().size)
        }

    @Test
    fun callbackCancellationPropagatesAndAttachesAsSuppressedOnPrimaryException() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val kpStoreB = FailOnAnsweredKeyPackageStore()
            val a = Device(keys)
            val b = Device(keys, kpStore = kpStoreB)
            linkedPair(a, b)

            // 1. On normal completion, CancellationException from callback propagates.
            b.groups.onOutboxUpdated = { throw CancellationException("callback cancelled") }
            val kpReq1 = a.groups.requestKeyPackages(b.slot(), want = 1, now = now + 10)
            val cancelled = assertFailsWith<CancellationException> { b.manager.ingest(kpReq1.signedEvent) }
            assertEquals("callback cancelled", cancelled.message)
            assertEquals(1, b.groups.peekOutbox().size)

            // 2. With a primary IOException in flight (after outbox enqueue), callback CancellationException is attached as suppressed.
            val keys2 = KeyPair()
            val kpStoreB2 = FailOnAnsweredKeyPackageStore()
            val a2 = Device(keys2)
            val b2 = Device(keys2, kpStore = kpStoreB2)
            linkedPair(a2, b2)
            kpStoreB2.failOnAnswered = true
            b2.groups.onOutboxUpdated = { throw CancellationException("callback cancelled during failure") }
            val kpReq2 = a2.groups.requestKeyPackages(b2.slot(), want = 1, now = now + 20)
            val primary = assertFailsWith<IOException> { b2.manager.ingest(kpReq2.signedEvent) }
            assertTrue(
                primary.suppressedExceptions.any { it is CancellationException && it.message == "callback cancelled during failure" },
                "callback CancellationException must be attached as suppressed without replacing primary IOException",
            )
            assertEquals(1, b2.groups.peekOutbox().size)
        }

    @Test
    fun configWithOnOutboxUpdatedPreservesDefaults() {
        val base =
            MarmotDeviceGroupConfig(
                InMemoryDeviceGroupTrustStore(),
                InMemoryPrivateKeyPackageStore(),
                relays,
                client = "client",
                platform = "JVM",
            )
        assertNull(base.onOutboxUpdated)
        var fired = false
        val withCallback = base.withOnOutboxUpdated { fired = true }
        assertNull(base.onOutboxUpdated, "withOnOutboxUpdated returns a new config instance")
        assertNotNull(withCallback.onOutboxUpdated).invoke()
        assertTrue(fired)
        assertEquals("client", withCallback.client)
        assertEquals("JVM", withCallback.platform)
    }
}
