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
import com.vitorpamplona.marmot.appComponents.EncryptedMediaPolicyV2
import com.vitorpamplona.marmot.appComponents.EncryptedMediaReferenceV2
import com.vitorpamplona.marmot.appComponents.MediaLocatorV2
import com.vitorpamplona.marmot.appComponents.MessageRetentionV1
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.accountSync.HistoryBundles
import com.vitorpamplona.marmot.features.accountSync.HistoryDelivery
import com.vitorpamplona.marmot.features.accountSync.HistoryEvent
import com.vitorpamplona.marmot.features.accountSync.HistoryKeys
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.groups.MarmotMessageStore
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.nipC7Chats.ChatEvent
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The roster fields a device writes for itself (client, platform, history key, its founding label),
 * renames, moving the device group to new relays, and history deliveries (kind 473) to a newly
 * linked device.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupHistoryTest {
    private val now = TimeUtils.now()
    private val relays = listOf("wss://relay.invalid")

    private inner class Device(
        keys: KeyPair,
        deviceGroups: Boolean = true,
        client: String = "",
        platform: String = "",
        relayProvider: (suspend () -> List<String>)? = null,
        val stateStore: SnapshotStateStore = SnapshotStateStore(),
        val messageStore: MarmotMessageStore = SnapshotMessageStore(),
        val bundleStore: SnapshotBundleStore = SnapshotBundleStore(),
        val trustStore: InMemoryDeviceGroupTrustStore = InMemoryDeviceGroupTrustStore(),
        val keyPackageStore: InMemoryPrivateKeyPackageStore = InMemoryPrivateKeyPackageStore(),
        val workStore: DeviceGroupWorkStore = InMemoryDeviceGroupWorkStore(),
        publisher: MarmotPublisher = ACCEPTING_RELAY,
    ) {
        val signer = NostrSignerInternal(keys)
        val manager =
            MarmotManager(
                signer,
                stateStore,
                messageStore,
                bundleStore,
                publisher = publisher,
                deviceGroupConfig =
                    if (deviceGroups) {
                        MarmotDeviceGroupConfig(
                            trustStore,
                            keyPackageStore,
                            relays,
                            relayProvider = relayProvider,
                            workStore = workStore,
                            client = client,
                            platform = platform,
                        )
                    } else {
                        null
                    },
            )
        val groups get() = manager.deviceGroups!!

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }
    }

    private class Linked(
        val link: ConfirmedLink,
        val keyPackage: KeyPackageEvent,
        val bundle: KeyPackageBundle,
    )

    private suspend fun pair(
        a: Device,
        b: Device,
    ): Linked {
        val kp = b.manager.generateKeyPackageEvent(relays = emptyList())
        val kpBytes = Base64.decode(kp.content)
        val kpRef = KeyPackageUtils.decodeKeyPackage(kpBytes).reference().toHexKey()
        val bundle = assertNotNull(b.manager.keyPackageRotationManager.findBundleByRef(KeyPackageUtils.decodeKeyPackage(kpBytes).reference()))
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
        return Linked(linked.link, kp, bundle)
    }

    /** A founds the device group with [ownLabel] for itself and links B; B's first Commit applied on both. */
    private suspend fun link(
        a: Device,
        b: Device,
        ownLabel: String = "",
    ): String {
        a.groups.start()
        b.groups.start()
        val linked = pair(a, b)
        val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now, ownLabel = ownLabel)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return founding.nostrGroupId
    }

    private suspend fun invite(of: Device): MarmotManager.MemberInvite {
        val kp = of.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(of.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    private suspend fun texts(
        device: Device,
        chat: String,
    ) = device.manager
        .loadStoredMessages(chat)
        .mapNotNull { Event.fromJsonOrNull(it) }
        .filter { it.kind == 9 }
        .map { it.content }
        .sorted()

    @Test
    fun eachDeviceWritesItsOwnClientPlatformAndHistoryKeyAndAnyDeviceRenames() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys, client = "amethyst", platform = "Desktop")
            val b = Device(keys, client = "amy", platform = "Linux")
            link(a, b, ownLabel = "Laptop")

            for (d in listOf(a, b)) {
                val roster = assertNotNull(d.groups.roster())
                val ea = assertNotNull(roster.device(a.slot()))
                val eb = assertNotNull(roster.device(b.slot()))
                assertEquals("Laptop", ea.label, "the founding entry carries the label the user gave")
                assertEquals("amethyst" to "Desktop", ea.client to ea.platform)
                assertEquals("B", eb.label)
                assertEquals("amy" to "Linux", eb.client to eb.platform, "the new device writes its own in its first Commit")
                assertNotNull(ea.historyKey)
                assertNotNull(eb.historyKey)
            }
            assertNull(a.groups.stageOwnEntryRefresh(), "an entry already current needs no update")

            // B renames A; the label and a fresh rename_id change, nothing else.
            val before = assertNotNull(b.groups.roster()?.device(a.slot()))
            val rename = assertNotNull(b.groups.stageRename(a.slot(), "Work laptop"))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(rename).event).signedEvent)
            val after = assertNotNull(a.groups.roster()?.device(a.slot()))
            assertEquals("Work laptop", after.label)
            assertNotEquals(before.renameId, after.renameId)
            assertEquals(before.copy(label = after.label, renameId = after.renameId), after)
            assertNull(a.groups.stageRename(a.slot(), "Work laptop"), "renaming to the same label is a no-op")
        }

    @Test
    fun theDeviceGroupStartsOnTheProvidersRelaysAndMovesWithTheAccount() =
        runBlocking<Unit> {
            val keys = KeyPair()
            var accountRelays = listOf("wss://b.relay.invalid/", "wss://a.relay.invalid/")
            val a = Device(keys, relayProvider = { accountRelays })
            val b = Device(keys)
            val deviceGroup = link(a, b)
            assertEquals(listOf("wss://a.relay.invalid/", "wss://b.relay.invalid/"), a.manager.groupView(deviceGroup)?.relays)

            assertNull(a.groups.stageRelays(accountRelays), "the same relays need no Commit")
            accountRelays = listOf("wss://c.relay.invalid/")
            val move = assertNotNull(a.groups.stageRelays(accountRelays))
            b.manager.ingest(assertNotNull(a.groups.applyStaged(move).event).signedEvent)
            for (d in listOf(a, b)) assertEquals(listOf("wss://c.relay.invalid/"), d.manager.groupView(deviceGroup)?.relays)
            assertTrue(a.groups.isTrustedDeviceGroup(deviceGroup) && b.groups.isTrustedDeviceGroup(deviceGroup), "the group id is kept")
        }

    /** A history scenario: C and A chat before B exists, then B is linked and added to the chat. */
    private inner class Scenario {
        val keys = KeyPair()
        val a = Device(keys)
        val b = Device(keys)
        val c = Device(KeyPair(), deviceGroups = false)
        val chat = "d4".repeat(32)
        lateinit var adds: List<MarmotDeviceGroupManager.SiblingAdd>
        lateinit var deliveries: List<OutboundGroupEvent>

        /** The chat with a message from each side, B linked and added, A's deliveries kept by B. */
        suspend fun upToTheDeliveries() {
            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val fromC = c.manager.buildTextMessage(chat, "hello from C")
            a.manager.ingest(fromC.outbound.signedEvent)
            val fromA = a.manager.buildTextMessage(chat, "hi from A")
            c.manager.ingest(fromA.outbound.signedEvent)
            assertEquals(listOf("hello from C", "hi from A"), texts(a, chat))

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            adds = a.groups.addNewDeviceToChats(b.slot(), now)
            assertEquals(1, adds.size)
            c.manager.ingest(
                adds
                    .single()
                    .result.event!!
                    .signedEvent,
            )
            assertEquals(1, a.groups.owedHistoryCount())

            // The deliveries go out before B has the chat: B keeps them until its sibling Welcome joins.
            deliveries = a.groups.historyDeliveries(now)
            assertEquals(1, deliveries.size)
            assertEquals(0, a.groups.owedHistoryCount())
            b.ingest(deliveries).forEach { assertIs<MarmotIngestResult.Ignored>(it) }
            assertEquals(1, b.groups.keptHistoryCount())
        }

        /** B joins the chat through its sibling Welcome, which imports the kept delivery. */
        suspend fun bJoins() {
            b.ingest(adds.single().deviceGroupEvents)
            assertTrue(b.manager.groupManager.isMember(chat))
        }
    }

    @Test
    fun aNewlyLinkedDeviceGetsTheEarlierMessagesOfTheChatsItIsAddedTo() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val b = s.b
            val chat = s.chat
            assertNull(b.groups.beforeHistoryImport, "no hook unless the app sets one")
            s.bJoins()
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(listOf("hello from C", "hi from A"), texts(b, chat))
            val imported = b.groups.drainImportedHistory().single()
            assertEquals(chat, imported.nostrGroupId)
            assertEquals(2, imported.events.size)
            assertTrue(imported.events.all { it is ChatEvent || it.kind != 9 }, "imported events are typed")
            assertEquals(imported.events.map { it.id }.toSet(), imported.epochs.keys)

            // Live traffic still reads after the import, and a second import adds nothing.
            val later = s.c.manager.buildTextMessage(chat, "after the link")
            assertIs<MarmotIngestResult.Message>(b.manager.ingest(later.outbound.signedEvent))
            b.ingest(s.deliveries)
            assertTrue(b.groups.drainImportedHistory().isEmpty())
            assertEquals(listOf("after the link", "hello from C", "hi from A"), texts(b, chat))
        }

    @Test
    fun theImportHookSeesTheFreshEventsBeforeTheStoreHoldsAnyOfThem() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val b = s.b
            val calls = ArrayList<Pair<String, List<String>>>()
            val storedAtCall = ArrayList<List<String>>()
            b.groups.beforeHistoryImport = { nostrGroupId, events ->
                calls.add(nostrGroupId to events.map { it.content }.sorted())
                storedAtCall.add(texts(b, nostrGroupId))
            }
            s.bJoins()
            assertEquals(listOf(s.chat to listOf("hello from C", "hi from A")), calls, "called once, with the chat and its fresh events")
            assertEquals(listOf(emptyList()), storedAtCall, "nothing of the bundle was stored when the hook ran")
            assertEquals(listOf("hello from C", "hi from A"), texts(b, s.chat))
            val imported = b.groups.drainImportedHistory().single()
            assertEquals(calls.single().second, imported.events.map { it.content }.sorted(), "the drain still reports the same events")

            // Events already held are not fresh: a second import neither calls the hook nor reports anything.
            b.ingest(s.deliveries)
            assertEquals(1, calls.size)
            assertTrue(b.groups.drainImportedHistory().isEmpty())
        }

    @Test
    fun aThrowingImportHookLeavesTheStoreUntouchedAndTheDeliveryKept() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val b = s.b
            var refusals = 0
            b.groups.beforeHistoryImport = { _, _ ->
                refusals++
                throw IllegalStateException("the read record could not be written")
            }
            s.bJoins()
            assertEquals(1, refusals)
            assertEquals(emptyList(), texts(b, s.chat), "no event of the refused bundle is stored")
            assertTrue(b.groups.drainImportedHistory().isEmpty(), "nothing is reported as imported")
            assertEquals(1, b.groups.keptHistoryCount(), "the delivery is kept for a later pass")

            // Each pass tries again until the hook lets it through.
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(2, refusals)
            assertEquals(1, b.groups.keptHistoryCount())
            b.groups.beforeHistoryImport = null
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(listOf("hello from C", "hi from A"), texts(b, s.chat))
            assertEquals(
                2,
                b.groups
                    .drainImportedHistory()
                    .single()
                    .events.size,
            )
        }

    @Test
    fun aDeliveryIsTheExactEncodingAndOpensOnlyForItsReceiver() {
        val receiver = HistoryKeys.keyPair(ByteArray(32) { 7 })
        val other = HistoryKeys.keyPair(ByteArray(32) { 8 })
        val from = "aa".repeat(32)
        val to = "bb".repeat(32)
        val chat = "cc".repeat(16)
        val key = ByteArray(32) { 1 }
        val hash = ByteArray(32) { 2 }
        val sealed = HistoryDelivery.seal(receiver.publicKey, from, to, chat, key, hash)
        assertEquals(115, sealed.size, "a sealed key and hash under 0x0001 is 115 bytes")
        val delivery = HistoryDelivery(from, to, chat, sealed, byteArrayOf(1, 2, 3), null)
        val parsed = assertNotNull(HistoryDelivery.parse(delivery.content()))
        assertContentEquals(byteArrayOf(1, 2, 3), parsed.bundle)
        val opened = assertNotNull(HistoryDelivery.open(receiver.privateKey, from, to, chat, parsed.sealed))
        assertContentEquals(key, opened.first)
        assertContentEquals(hash, opened.second)
        assertNull(HistoryDelivery.open(other.privateKey, from, to, chat, parsed.sealed), "sealed to another device")
        assertNull(HistoryDelivery.open(receiver.privateKey, from, from, chat, parsed.sealed), "bound to its receiver")
        assertNull(HistoryDelivery.parse(delivery.content().replace(",\"to\"", ", \"to\"")), "whitespace drops it")
        assertNull(HistoryDelivery.parse(delivery.content().replace("\"v\":1", "\"v\":2")))
        val blossom = HistoryDelivery(from, to, chat, sealed, null, listOf("https://blossom.invalid"))
        assertEquals(listOf("https://blossom.invalid"), HistoryDelivery.parse(blossom.content())?.blossom)
        assertNull(HistoryDelivery.parse(blossom.content().replace("https://blossom.invalid", "https://blossom.invalid?x=1")))
    }

    @Test
    fun aLongHistorySplitsIntoConsecutiveStretches() {
        val signer = NostrSignerInternal(KeyPair())
        val chat = "ee".repeat(16)
        val events =
            (0 until 60).map { i ->
                val rumor = RumorAssembler.assembleRumor<Event>(signer.pubKey, eventTemplate<Event>(kind = 9, description = "x".repeat(900) + i, createdAt = 1_000L + i) {})
                HistoryEvent(rumor, epoch = 1)
            }
        val bundles = HistoryBundles.split(chat, events)
        assertTrue(bundles.size > 1)
        val parsed = bundles.map { assertNotNull(HistoryBundles.parse(it, chat, now)) }
        assertTrue(bundles.all { it.encodeToByteArray().size <= HistoryBundles.INLINE_MAX_PLAINTEXT })
        for (i in 1 until parsed.size) assertEquals(parsed[i - 1].to, parsed[i].from)
        assertEquals(events.map { it.event.id }.toSet(), parsed.flatMap { b -> b.events.map { it.event.id } }.toSet())
        assertNull(HistoryBundles.parse(bundles.first(), "ff".repeat(16), now), "a bundle for another chat is dropped")
        assertNull(HistoryBundles.parse(bundles.first().replaceFirst("\"v\":1", "\"v\":1,\"v\":1"), chat, now), "a repeated member drops it")
        val tampered = bundles.first().replaceFirst("x", "y")
        assertTrue(HistoryBundles.parse(tampered, chat, now)!!.events.size < parsed.first().events.size, "an event whose id does not match is left out")
    }

    @Test
    fun importKeptHistoryDefersWhenRosterIsMissingAndImportsOnceRosterReturns() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val b = s.b
            val deviceGroupId = assertNotNull(b.groups.deviceGroupNostrId())
            val savedDeviceGroupState = assertNotNull(b.manager.groupManager.getGroup(deviceGroupId)).saveState()

            // Join the chat while holding import back so the delivery stays kept.
            b.groups.beforeHistoryImport = { _, _ -> throw IllegalStateException("defer until roster drops") }
            s.bJoins()
            assertEquals(1, b.groups.keptHistoryCount())
            b.groups.beforeHistoryImport = null

            // Drop in-memory device group so roster() returns null.
            b.manager.groupManager.removeGroupState(deviceGroupId)
            assertNull(b.groups.roster())

            // Ingesting a chat event (which triggers deviceGroups.refresh()), calling refresh(), and calling
            // importKeptHistory() directly must all defer without deleting the kept delivery.
            val liveFromC = s.c.manager.buildTextMessage(s.chat, "live while roster missing")
            assertIs<MarmotIngestResult.Message>(b.manager.ingest(liveFromC.outbound.signedEvent))
            b.groups.refresh()
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(1, b.groups.keptHistoryCount())
            assertEquals(listOf("live while roster missing"), texts(b, s.chat))

            // Restore the device group state -> roster returns and kept history imports cleanly.
            b.manager.groupManager.adoptGroup(
                deviceGroupId,
                MlsGroup.restore(
                    savedDeviceGroupState,
                    MarmotGroupPolicy,
                ),
            )
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(listOf("hello from C", "hi from A", "live while roster missing"), texts(b, s.chat))
        }

    private class FaultyRecordEpochMessageStore(
        private val inner: SnapshotMessageStore,
    ) : MarmotMessageStore by inner {
        var failRecordEpoch = true

        override suspend fun recordEpoch(
            nostrGroupId: String,
            innerEventId: String,
            epoch: Long,
        ) {
            if (failRecordEpoch) throw IllegalStateException("transient epoch store failure")
            inner.recordEpoch(nostrGroupId, innerEventId, epoch)
        }
    }

    @Test
    fun beforeHistoryImportEventsReceivesMetadataPinsWireRetentionAndRetainsDeliveryOnFailure() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val msgBackingB = SnapshotMessageStore()
            val faultyStoreB = FaultyRecordEpochMessageStore(msgBackingB)
            val a = Device(keys)
            val b = Device(keys, messageStore = faultyStoreB)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "da".repeat(32)

            // Create chat with 60s retention; C sends a message under 60s retention.
            a.manager.createCurrentProfileGroup(chat, relays, null, retention = MessageRetentionV1(60uL))
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val sent = c.manager.buildTextMessage(chat, "short retention message")
            a.manager.ingest(sent.outbound.signedEvent)

            // Change chat retention to 86_400s BEFORE linking/exporting to B.
            val update = a.manager.setMessageRetention(chat, 86_400uL)
            c.manager.ingest(update.signedEvent)
            assertEquals(86_400L, a.manager.retentionSeconds(chat))

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            val deliveries = a.groups.historyDeliveries(now)
            b.ingest(deliveries)

            val seenItems = ArrayList<HistoryEvent>()
            b.groups.beforeHistoryImportEvents = { _, items ->
                seenItems.addAll(items)
            }

            // B joins the chat while recordEpoch throws -> delivery must stay kept.
            b.ingest(add.deviceGroupEvents)
            assertEquals(1, seenItems.size)
            assertEquals(60L, seenItems.single().retention)
            assertEquals(1, b.groups.keptHistoryCount())
            assertTrue(b.groups.drainImportedHistory().isEmpty())

            // Recovery pass succeeds and pins expiry to createdAt + 60L (not 86_400L).
            faultyStoreB.failRecordEpoch = false
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())
            val recordedExpiry = b.manager.messageExpiries(chat)[sent.innerEvent.id]
            assertEquals(sent.innerEvent.createdAt + 60L, recordedExpiry)
        }

    private class FaultyWorkStore(
        private val inner: InMemoryDeviceGroupWorkStore,
    ) : DeviceGroupWorkStore {
        var failLoad = true
        var failSave = false

        override suspend fun load(): DeviceGroupWork? {
            if (failLoad) throw IllegalStateException("transient work load failure")
            return inner.load()
        }

        override suspend fun save(work: DeviceGroupWork) {
            if (failSave) throw IllegalStateException("transient work save failure")
            inner.save(work)
        }
    }

    @Test
    fun workLoadFailureNeverAllowsSaveToOverwriteDurableWork() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            assertNotNull(a.groups.stageRename(b.slot(), "Desk Phone"))
            val durableBefore = assertNotNull(a.workStore.load())
            assertEquals(1, durableBefore.edits.size)

            // Restart A over a transiently failing workStore.load(), capturing failure status & callback.
            val faultyWork = FaultyWorkStore(a.workStore as InMemoryDeviceGroupWorkStore)
            val restarted =
                Device(
                    keys,
                    stateStore = a.stateStore,
                    messageStore = a.messageStore,
                    bundleStore = a.bundleStore,
                    trustStore = a.trustStore,
                    keyPackageStore = a.keyPackageStore,
                    workStore = faultyWork,
                )
            var callbackError: Throwable? = null
            restarted.groups.onWorkLoadError = { callbackError = it }
            restarted.manager.restoreAll()
            restarted.groups.start()
            assertTrue(restarted.groups.isWorkLoadFailed)
            assertNotNull(callbackError)

            // Trigger an operation that modifies edits and calls saveWork() while load still fails.
            restarted.groups.importKeptHistory(now, fetch = false)
            restarted.groups.stageRename(b.slot(), "Overwritten Label")
            assertEquals(durableBefore, a.workStore.load(), "durable work must remain intact despite load failure")

            // Once load recovers, durable edits return intact and failure flag clears.
            faultyWork.failLoad = false
            restarted.groups.refresh()
            assertFalse(restarted.groups.isWorkLoadFailed)
            assertNotNull(restarted.groups.stageRename(a.slot(), "Main Laptop"))
            val recoveredEdits = assertNotNull(a.workStore.load()).edits
            assertTrue(recoveredEdits.any { it.slot == b.slot() && it.label == "Desk Phone" })
            assertTrue(recoveredEdits.any { it.slot == a.slot() && it.label == "Main Laptop" })

            // Permanent decode failure can be cleared explicitly by the host via clearWork().
            faultyWork.failLoad = true
            val corruptRestart =
                Device(
                    keys,
                    stateStore = a.stateStore,
                    messageStore = a.messageStore,
                    bundleStore = a.bundleStore,
                    trustStore = a.trustStore,
                    keyPackageStore = a.keyPackageStore,
                    workStore = faultyWork,
                )
            corruptRestart.manager.restoreAll()
            corruptRestart.groups.start()
            assertTrue(corruptRestart.groups.isWorkLoadFailed)
            faultyWork.failLoad = false
            corruptRestart.groups.clearWork()
            assertFalse(corruptRestart.groups.isWorkLoadFailed)
            assertTrue(
                assertNotNull(a.workStore.load())
                    .edits
                    .isEmpty(),
            )
        }

    @Test
    fun resetLocalCopyClearsInMemoryAndPersistedWorkBeforeRelink() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val b = s.b
            assertEquals(1, b.groups.keptHistoryCount())
            assertEquals(
                1,
                b.workStore
                    .load()
                    ?.kept
                    ?.size,
            )

            b.groups.resetLocalCopy()
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(0, b.groups.owedHistoryCount())
            assertTrue(b.groups.keptEdits().isEmpty())
            val cleared = assertNotNull(b.workStore.load())
            assertTrue(cleared.kept.isEmpty())
            assertTrue(cleared.owed.isEmpty())
            assertTrue(cleared.edits.isEmpty())
            assertTrue(cleared.attachmentKeys.isEmpty())

            // Re-initialize over the same persisted stores: pre-unlink kept deliveries do not return.
            val bRestarted =
                Device(
                    s.keys,
                    stateStore = b.stateStore,
                    messageStore = b.messageStore,
                    bundleStore = b.bundleStore,
                    trustStore = b.trustStore,
                    keyPackageStore = b.keyPackageStore,
                    workStore = b.workStore,
                )
            bRestarted.manager.restoreAll()
            bRestarted.groups.start()
            assertEquals(0, bRestarted.groups.keptHistoryCount())
        }

    @Test
    fun malformedKeptDeliveryInWorkStoreFailsLoadWithoutDiscardingRecord() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val seedStore = InMemoryDeviceGroupWorkStore()
            seedStore.save(
                DeviceGroupWork(
                    kept = listOf(DeviceGroupWork.KeptDelivery("not valid json", ByteArray(32), ByteArray(32), now)),
                    edits = listOf(DeviceGroupWork.KeptEdit("aa".repeat(32), "Kept Name", null, listOf("bb".repeat(8)), emptyList())),
                ),
            )
            val faultyStore = FaultyWorkStore(seedStore).apply { failLoad = false }
            val a = Device(keys, workStore = faultyStore)
            var errorCount = 0
            a.groups.onWorkLoadError = { errorCount++ }
            a.groups.start()
            a.groups.refresh()

            assertTrue(a.groups.isWorkLoadFailed)
            assertEquals(1, errorCount, "onWorkLoadError fires once on failure transition")
            assertEquals(1, seedStore.load()?.kept?.size, "malformed kept delivery remains untouched in durable store")
            assertEquals(1, seedStore.load()?.edits?.size)

            // Host can recover explicitly via clearWork(), and failed saves do not clear failure status.
            faultyStore.failSave = true
            assertFailsWith<IllegalStateException> { a.groups.clearWork() }
            assertTrue(a.groups.isWorkLoadFailed)
            assertEquals(1, seedStore.load()?.kept?.size)

            faultyStore.failSave = false
            a.groups.clearWork()
            assertFalse(a.groups.isWorkLoadFailed)
            assertTrue(
                seedStore
                    .load()
                    ?.kept
                    .orEmpty()
                    .isEmpty(),
            )
        }

    @Test
    fun resetLocalCopyPropagatesSaveFailureWithoutClearingInMemoryOrTrustState() =
        runBlocking<Unit> {
            val s = Scenario()
            s.upToTheDeliveries()
            val backing = s.b.workStore as InMemoryDeviceGroupWorkStore
            val faulty = FaultyWorkStore(backing).apply { failLoad = false }
            val b =
                Device(
                    s.keys,
                    stateStore = s.b.stateStore,
                    messageStore = s.b.messageStore,
                    bundleStore = s.b.bundleStore,
                    trustStore = s.b.trustStore,
                    keyPackageStore = s.b.keyPackageStore,
                    workStore = faulty,
                )
            b.manager.restoreAll()
            b.groups.start()
            assertEquals(1, b.groups.keptHistoryCount())
            val trustedBefore = assertNotNull(b.groups.deviceGroupNostrId())

            faulty.failSave = true
            assertFailsWith<IllegalStateException> { b.groups.resetLocalCopy() }
            assertEquals(1, b.groups.keptHistoryCount())
            assertEquals(trustedBefore, b.groups.deviceGroupNostrId())

            faulty.failSave = false
            b.groups.resetLocalCopy()
            assertEquals(0, b.groups.keptHistoryCount())
            assertNull(b.groups.deviceGroupNostrId())
            assertTrue(
                backing
                    .load()
                    ?.kept
                    .orEmpty()
                    .isEmpty(),
            )
        }

    @Test
    fun attachmentKeySaveFailureKeepsDeliveryAndRecoversWithoutRepeatingImportHook() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val workBackingB = InMemoryDeviceGroupWorkStore()
            val faultyWorkB = FaultyWorkStore(workBackingB).apply { failLoad = false }
            val a = Device(keys)
            val b = Device(keys, workStore = faultyWorkB)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "db".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val mediaBytes = "marmot photo".encodeToByteArray()
            val encrypted = c.manager.encryptMediaForSend(chat, mediaBytes, "image/jpeg", "marmot.jpg")
            val reference =
                EncryptedMediaReferenceV2(
                    locators = listOf(MediaLocatorV2(EncryptedMediaPolicyV2.INITIAL_LOCATOR_KIND, "https://blossom.invalid/x")),
                    ciphertextSha256 = encrypted.result.ciphertextSha256,
                    plaintextSha256 = encrypted.result.plaintextSha256,
                    nonce = encrypted.result.nonce,
                    mediaType = "image/jpeg",
                    filename = "marmot.jpg",
                )
            val picture = c.manager.buildMediaMessage(chat, reference, "look", sourceEpoch = encrypted.epoch)
            a.manager.ingest(picture.outbound.signedEvent)

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            val deliveries = a.groups.historyDeliveries(now)
            b.ingest(deliveries)
            assertEquals(1, b.groups.keptHistoryCount())

            var hookCalls = 0
            b.groups.beforeHistoryImport = { _, _ -> hookCalls++ }

            // Fail saving imported attachment keys after storing event+epoch -> delivery stays kept.
            faultyWorkB.failSave = true
            b.ingest(add.deviceGroupEvents)
            assertEquals(1, hookCalls)
            assertEquals(1, b.groups.keptHistoryCount())
            assertNull(b.groups.importedFileKey(chat, reference.ciphertextSha256.toHexKey()))
            assertTrue(
                workBackingB
                    .load()
                    ?.attachmentKeys
                    .orEmpty()
                    .isEmpty(),
            )

            // Recovery persists the missing attachment keys without re-running beforeHistoryImport!
            faultyWorkB.failSave = false
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(1, hookCalls, "hook must not re-run when only attachment keys remained unpersisted")
            assertEquals(0, b.groups.keptHistoryCount())
            assertNotNull(b.groups.importedFileKey(chat, reference.ciphertextSha256.toHexKey()))
            assertEquals(1, workBackingB.load()?.attachmentKeys?.size)
        }

    @Test
    fun concurrentResetDuringBlobFetchNeverResurrectsPreResetWorkOrKeys() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "dc".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            // Send >200 KB of distinct messages so history spills onto Blossom bundles.
            val blobs = HashMap<String, ByteArray>()
            repeat(260) { i ->
                val msg = c.manager.buildTextMessage(chat, "msg-$i-" + "z".repeat(900))
                a.manager.ingest(msg.outbound.signedEvent)
            }
            a.groups.historyBlobUploader = { bytes ->
                blobs[HistoryDelivery.hash(bytes).toHexKey()] = bytes
                listOf("http://127.0.0.1:1/")
            }

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            val deliveries = a.groups.historyDeliveries(now)
            assertTrue(blobs.isNotEmpty(), "history should spill onto Blossom bundles")
            b.ingest(add.deviceGroupEvents)
            b.ingest(deliveries)
            assertTrue(b.groups.keptHistoryCount() > 0)

            val fetchEntered = CompletableDeferred<Unit>()
            val allowFetchComplete = CompletableDeferred<Unit>()
            b.groups.historyBlobFetcher = { url, _ ->
                fetchEntered.complete(Unit)
                allowFetchComplete.await()
                blobs[url.substringAfterLast('/')]
            }

            coroutineScope {
                val importer = launch { b.groups.importKeptHistory(now, fetch = true) }
                fetchEntered.await()
                b.groups.resetLocalCopy()
                allowFetchComplete.complete(Unit)
                importer.join()
            }

            assertEquals(0, b.groups.keptHistoryCount())
            assertTrue(
                b.workStore
                    .load()
                    ?.kept
                    .orEmpty()
                    .isEmpty(),
            )
            assertTrue(
                b.workStore
                    .load()
                    ?.attachmentKeys
                    .orEmpty()
                    .isEmpty(),
            )
        }

    private class FaultyMessageStore(
        private val inner: SnapshotMessageStore,
    ) : MarmotMessageStore by inner {
        var failAppendContaining: String? = null
        var failRecordVerdict: Boolean = false
        var failRecordExpiry: Boolean = false

        override suspend fun appendMessage(
            nostrGroupId: String,
            innerEventJson: String,
        ) {
            val needle = failAppendContaining
            if (needle != null && needle in innerEventJson) {
                throw IllegalStateException("simulated append failure for $needle")
            }
            inner.appendMessage(nostrGroupId, innerEventJson)
        }

        override suspend fun recordModerationVerdict(
            nostrGroupId: String,
            innerEventId: String,
            authorized: Boolean,
        ) {
            if (failRecordVerdict) throw IllegalStateException("simulated verdict store failure")
            inner.recordModerationVerdict(nostrGroupId, innerEventId, authorized)
        }

        override suspend fun recordExpiry(
            nostrGroupId: String,
            innerEventId: String,
            expiresAtSecs: Long,
        ) {
            if (failRecordExpiry) throw IllegalStateException("simulated expiry store failure")
            inner.recordExpiry(nostrGroupId, innerEventId, expiresAtSecs)
        }
    }

    @Test
    fun partialImportFailureLeavesAttachmentKeysOutOfMemoryAndRecoversOnRetry() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val faultyMsgsB = FaultyMessageStore(SnapshotMessageStore())
            val workBackingB = InMemoryDeviceGroupWorkStore()
            val a = Device(keys)
            val b = Device(keys, messageStore = faultyMsgsB, workStore = workBackingB)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "dd".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val mediaBytes = "photo-partial".encodeToByteArray()
            val encrypted = c.manager.encryptMediaForSend(chat, mediaBytes, "image/jpeg", "p.jpg")
            val reference =
                EncryptedMediaReferenceV2(
                    locators = listOf(MediaLocatorV2(EncryptedMediaPolicyV2.INITIAL_LOCATOR_KIND, "https://blossom.invalid/p")),
                    ciphertextSha256 = encrypted.result.ciphertextSha256,
                    plaintextSha256 = encrypted.result.plaintextSha256,
                    nonce = encrypted.result.nonce,
                    mediaType = "image/jpeg",
                    filename = "p.jpg",
                )
            val picture = c.manager.buildMediaMessage(chat, reference, "picture-first", sourceEpoch = encrypted.epoch)
            a.manager.ingest(picture.outbound.signedEvent)
            // Advance the epoch before followup so HistoryPosition strictly orders picture first.
            val tick = c.manager.selfUpdate(chat)
            a.manager.ingest(tick.signedEvent)
            val followup = c.manager.buildTextMessage(chat, "followup-fails-mid-bundle")
            a.manager.ingest(followup.outbound.signedEvent)

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            b.ingest(a.groups.historyDeliveries(now))

            val seenBatches = ArrayList<List<String>>()
            b.groups.beforeHistoryImport = { _, events -> seenBatches.add(events.map { it.content }) }

            faultyMsgsB.failAppendContaining = "followup-fails-mid-bundle"
            b.ingest(add.deviceGroupEvents)
            assertEquals(1, b.groups.keptHistoryCount())
            assertNull(b.groups.importedFileKey(chat, reference.ciphertextSha256.toHexKey()))
            assertTrue(
                workBackingB
                    .load()
                    ?.attachmentKeys
                    .orEmpty()
                    .isEmpty(),
            )

            faultyMsgsB.failAppendContaining = null
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(listOf("followup-fails-mid-bundle"), seenBatches[1])
            assertNotNull(b.groups.importedFileKey(chat, reference.ciphertextSha256.toHexKey()))
        }

    @Test
    fun moderationVerdictPersistenceFailureKeepsDeliveryAndRecoversGrantOnRestart() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val msgBackingB = SnapshotMessageStore()
            val faultyMsgsB = FaultyMessageStore(msgBackingB)
            val a = Device(keys)
            val b = Device(keys, messageStore = faultyMsgsB)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "de".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val spam = c.manager.buildTextMessage(chat, "spam-to-delete")
            a.manager.ingest(spam.outbound.signedEvent)
            val removal = a.manager.buildAdminDeletionMessage(chat, spam.innerEvent.id)
            c.manager.ingest(removal.outbound.signedEvent)

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            b.ingest(a.groups.historyDeliveries(now))

            faultyMsgsB.failRecordVerdict = true
            b.ingest(add.deviceGroupEvents)
            assertEquals(1, b.groups.keptHistoryCount())
            assertNull(b.manager.moderationVerdict(chat, removal.innerEvent.id))
            assertTrue(msgBackingB.loadModerationVerdicts(chat).isEmpty())

            faultyMsgsB.failRecordVerdict = false
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())

            val bRestarted =
                Device(
                    keys,
                    stateStore = b.stateStore,
                    messageStore = msgBackingB,
                    bundleStore = b.bundleStore,
                    trustStore = b.trustStore,
                    keyPackageStore = b.keyPackageStore,
                    workStore = b.workStore,
                )
            bRestarted.manager.restoreAll()
            bRestarted.groups.start()
            assertEquals(listOf(spam.innerEvent.id), bRestarted.manager.adminRemovalTargets(chat, removal.innerEvent))
        }

    @Test
    fun expiryWriteFailureDuringStrictImportNeverAppendsPlaintextWithoutExpiry() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val msgBackingB = SnapshotMessageStore()
            val faultyMsgsB = FaultyMessageStore(msgBackingB)
            val a = Device(keys)
            val b = Device(keys, messageStore = faultyMsgsB)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "df".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null, retention = MessageRetentionV1(60uL))
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val sent = c.manager.buildTextMessage(chat, "ephemeral-text")
            a.manager.ingest(sent.outbound.signedEvent)

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            c.manager.ingest(add.result.event!!.signedEvent)
            b.ingest(a.groups.historyDeliveries(now))

            faultyMsgsB.failRecordExpiry = true
            b.ingest(add.deviceGroupEvents)
            assertEquals(1, b.groups.keptHistoryCount())
            assertTrue(b.manager.loadStoredMessages(chat).isEmpty(), "plaintext must not be stored when expiry write fails")
            assertTrue(msgBackingB.loadExpiries(chat).isEmpty())

            faultyMsgsB.failRecordExpiry = false
            b.groups.importKeptHistory(now, fetch = false)
            assertEquals(0, b.groups.keptHistoryCount())
            assertEquals(listOf("ephemeral-text"), texts(b, chat))
            assertEquals(sent.innerEvent.createdAt + 60L, b.manager.messageExpiries(chat)[sent.innerEvent.id])
        }

    @Test
    fun concurrentResetDuringAddSiblingToChatPreventsStaleOwedHistoryPersistence() =
        runBlocking<Unit> {
            val keys = KeyPair()
            var gatePublish = false
            val publishEntered = CompletableDeferred<Unit>()
            val allowPublishFinish = CompletableDeferred<Unit>()
            val a =
                Device(
                    keys,
                    publisher =
                        MarmotPublisher { _, _ ->
                            if (gatePublish && publishEntered.complete(Unit)) {
                                allowPublishFinish.await()
                            }
                            true
                        },
                )
            val b = Device(keys)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "e0".repeat(32)

            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            a.manager.ingest(
                c.manager
                    .buildTextMessage(chat, "history-msg")
                    .outbound.signedEvent,
            )

            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))

            gatePublish = true
            coroutineScope {
                val adding = launch { a.groups.addSiblingToChat(chat, b.slot(), now) }
                publishEntered.await()
                a.groups.resetLocalCopy()
                allowPublishFinish.complete(Unit)
                adding.join()
            }

            assertEquals(0, a.groups.owedHistoryCount())
            assertTrue(
                a.workStore
                    .load()
                    ?.owed
                    .orEmpty()
                    .isEmpty(),
            )
        }

    @Test
    fun liveAdminActionRecordsInMemoryVerdictAndPinsExpiryWhenVerdictStoreThrows() =
        runBlocking<Unit> {
            val admin = Device(KeyPair())
            val msgBacking = SnapshotMessageStore()
            val faultyMsgs = FaultyMessageStore(msgBacking)
            val reader = Device(KeyPair(), deviceGroups = false, messageStore = faultyMsgs)
            val chat = "e1".repeat(32)

            admin.manager.createCurrentProfileGroup(chat, relays, null, retention = MessageRetentionV1(60uL))
            reader.manager.ingest(
                admin.manager
                    .addMemberInvites(chat, listOf(invite(reader)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            val spam = reader.manager.buildTextMessage(chat, "live-spam")
            admin.manager.ingest(spam.outbound.signedEvent)
            val removal = admin.manager.buildAdminDeletionMessage(chat, spam.innerEvent.id)

            faultyMsgs.failRecordVerdict = true
            assertIs<MarmotIngestResult.Message>(reader.manager.ingest(removal.outbound.signedEvent))
            assertTrue(msgBacking.loadModerationVerdicts(chat).isEmpty())
            assertEquals(true, reader.manager.moderationVerdict(chat, removal.innerEvent.id))
            assertEquals(listOf(spam.innerEvent.id), reader.manager.adminRemovalTargets(chat, removal.innerEvent))
            assertEquals(removal.innerEvent.createdAt + 60L, reader.manager.messageExpiries(chat)[removal.innerEvent.id])
            assertEquals(removal.innerEvent.createdAt + 60L, msgBacking.loadExpiries(chat)[removal.innerEvent.id])
        }

    /** A store read that fails once while a history is built must not read as "sent". */
    @Test
    fun aHistoryThatCouldNotBeBuiltStaysOwed() =
        runBlocking<Unit> {
            val keys = KeyPair()
            var failing = ""
            val inner = SnapshotMessageStore()
            val store =
                object : MarmotMessageStore by inner {
                    override suspend fun loadMessages(nostrGroupId: String): List<String> {
                        check(failing != "messages") { "database is locked" }
                        return inner.loadMessages(nostrGroupId)
                    }

                    override suspend fun loadEpochs(nostrGroupId: String): Map<String, Long> {
                        check(failing != "epochs") { "database is locked" }
                        return inner.loadEpochs(nostrGroupId)
                    }

                    override suspend fun loadExpiries(nostrGroupId: String): Map<String, Long> {
                        check(failing != "expiries") { "database is locked" }
                        return inner.loadExpiries(nostrGroupId)
                    }
                }
            val a = Device(keys, messageStore = store)
            val b = Device(keys)
            val chat = "d4".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            a.manager.addMemberInvites(chat, listOf(invite(Device(KeyPair(), deviceGroups = false))), emptyList())
            a.manager.buildTextMessage(chat, "hi from A")
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            a.groups.addNewDeviceToChats(b.slot(), now)

            for (table in listOf("messages", "epochs", "expiries")) {
                failing = table
                assertTrue(a.groups.historyDeliveries(now).isEmpty(), table)
                assertEquals(1, a.groups.owedHistoryCount(), "not sent for want of the $table, so still owed")
            }
            failing = ""
            assertEquals(1, a.groups.historyDeliveries(now).size)
            assertEquals(0, a.groups.owedHistoryCount())
        }

    /** A store that keeps each delivery as its own record; [failUpdates] plays a disk that refuses them. */
    private class SplitWorkStore : DeviceGroupWorkStore {
        var record: DeviceGroupWork? = null
        var fullSaves = 0
        var updates = 0
        var failUpdates = false

        override suspend fun load(): DeviceGroupWork? = record

        override suspend fun save(work: DeviceGroupWork) {
            fullSaves++
            record = work
        }

        override suspend fun updateKept(
            added: List<DeviceGroupWork.KeptDelivery>,
            removed: List<DeviceGroupWork.KeptDelivery>,
        ): Boolean {
            check(!failUpdates) { "disk full" }
            updates++
            val work = record ?: DeviceGroupWork()
            val gone = removed.map { it.content }.toSet()
            record = work.copy(kept = work.kept.filter { it.content !in gone } + added)
            return true
        }
    }

    @Test
    fun aStoreThatSplitsKeptDeliveriesIsNotRewrittenForEachOne() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val work = SplitWorkStore()
            val b = Device(keys, workStore = work)
            val chats = listOf("d1", "d2", "d3").map { it.repeat(32) }
            for (chat in chats) {
                a.manager.createCurrentProfileGroup(chat, relays, null)
                a.manager.addMemberInvites(chat, listOf(invite(Device(KeyPair(), deviceGroups = false))), emptyList())
                a.manager.buildTextMessage(chat, "in ${chat.take(2)}")
            }
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            val adds = a.groups.addNewDeviceToChats(b.slot(), now)
            val deliveries = a.groups.historyDeliveries(now)
            assertEquals(3, deliveries.size)

            val savesBefore = work.fullSaves
            b.ingest(deliveries.take(1))
            assertEquals(1, work.record?.kept?.size)
            assertEquals(savesBefore, work.fullSaves, "an arrival writes only itself")

            // An update that fails leaves the record behind; the next write must bring all of it.
            work.failUpdates = true
            b.ingest(deliveries.subList(1, 2))
            assertEquals(1, work.record?.kept?.size)
            work.failUpdates = false
            b.ingest(deliveries.drop(2))
            assertEquals(3, work.record?.kept?.size, "the delivery whose update failed is not lost")
            assertEquals(savesBefore + 1, work.fullSaves)

            // Joining a chat drops its delivery from the record, again without a full save.
            b.ingest(adds.first().deviceGroupEvents)
            assertEquals(2, b.groups.keptHistoryCount())
            assertEquals(2, work.record?.kept?.size)
            assertEquals(savesBefore + 1, work.fullSaves)
            assertEquals(2, work.updates)
        }
}
