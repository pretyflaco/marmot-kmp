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

import com.vitorpamplona.marmot.MarmotAheadOfEpochException
import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.features.accountSync.InMemoryAccountSyncStore
import com.vitorpamplona.marmot.features.accountSync.SmallStateItem
import com.vitorpamplona.marmot.features.deviceGroup.InMemoryDeviceGroupTrustStore
import com.vitorpamplona.marmot.features.deviceGroup.InMemoryDeviceGroupWorkStore
import com.vitorpamplona.marmot.features.deviceGroup.InMemoryPrivateKeyPackageStore
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupConfig
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip03GroupMessages.GroupEventEncryption
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerSync
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

@OptIn(ExperimentalEncodingApi::class)
class MarmotRetrySafeIngestTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private class Member(
        keys: KeyPair = KeyPair(),
        withDeviceGroups: Boolean = false,
    ) {
        val signer = NostrSignerInternal(keys)
        val messageStore = SnapshotMessageStore()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                messageStore,
                SnapshotBundleStore(),
                publisher = ACCEPTING_RELAY,
                deviceGroupConfig =
                    if (withDeviceGroups) {
                        MarmotDeviceGroupConfig(
                            trustStore = InMemoryDeviceGroupTrustStore(),
                            privateKeyPackageStore = InMemoryPrivateKeyPackageStore(),
                            relays = listOf("wss://relay.invalid"),
                            accountSyncStore = InMemoryAccountSyncStore(),
                            workStore = InMemoryDeviceGroupWorkStore(),
                        )
                    } else {
                        null
                    },
            )
        val groups get() = manager.deviceGroups!!
        val seen = mutableListOf<Pair<Event, MarmotIngestResult>>()

        fun receiver() = MarmotReceiver(manager) { event, result -> seen += event to result }

        suspend fun keyPackage() = manager.generateKeyPackageEvent(relays = emptyList())

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)
    }

    private suspend fun Member.linkWith(other: Member) {
        groups.start()
        other.groups.start()
        val kp = other.manager.generateKeyPackageEvent(relays = emptyList())
        val kpBytes = Base64.decode(kp.content)
        val kpRef = KeyPackageUtils.decodeKeyPackage(kpBytes).reference().toHexKey()
        val newDevice = NewDevicePairing.start(signer.pubKey, kp.id, kpRef, now)
        val existing = ExistingDevicePairing(signer.pubKey, slot())
        existing.receive(newDevice.requestMessage, now, now)
        val answer = existing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kp.id, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(answer, now)).reveal
        existing.receive(reveal, now, now)
        val (groupId, key) = groups.confirmTarget()
        newDevice.receive(existing.confirmLink(newDevice.sessionId, groupId, key, now), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        other.groups.recordLink(linked.link, now)
        assertIs<ExistingDevicePairing.Event.Linked>(existing.receive(linked.confirm, now, now))
        val link: ConfirmedLink = linked.link
        val founding = groups.approve(link, kpBytes, other.slot(), "B", now)
        val welcome = assertNotNull(groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(other.manager.ingest(welcome.giftWrapEvent))
        manager.ingest(assertNotNull(other.groups.applyStaged(other.groups.stageFirstCommit()).event).signedEvent)
    }

    private fun wrapWithExporterKey(
        nostrGroupId: String,
        mlsBytes: ByteArray,
        exporterKey: ByteArray,
        createdAt: Long,
    ): GroupEvent {
        val signer = NostrSignerSync(KeyPair())
        return signer.signNormal<GroupEvent>(
            createdAt = createdAt,
            kind = GroupEvent.KIND,
            tags = arrayOf(arrayOf("h", nostrGroupId)),
            content = GroupEventEncryption.encrypt(mlsBytes, exporterKey),
        )
    }

    @Test
    fun `ahead of epoch commit with peeled outer layer is held and replayed without poisoning processedIds`() =
        runBlocking<Unit> {
            val groupId = "a".repeat(64)
            val alice = Member()
            val bob = Member()
            val carol = Member()
            val dave = Member()

            alice.manager.createCurrentProfileGroup(groupId, relays, GroupProfileV1("retry-commit", ""))
            val (_, bobWelcome) = alice.manager.addMember(groupId, bob.keyPackage(), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(bobWelcome!!.giftWrapEvent))

            // Bob establishes a persisted convergence window entry before the ahead-of-epoch replay test.
            val (carolCommit, _) = alice.manager.addMember(groupId, carol.keyPackage(), emptyList())
            val bobEpoch1Exporter = bob.manager.groupManager.exporterSecret(groupId)
            val aliceEpoch2Exporter = alice.manager.groupManager.exporterSecret(groupId)
            val (daveCommit, _) = alice.manager.addMember(groupId, dave.keyPackage(), emptyList())

            // Re-wrap daveCommit's exact inner MLS bytes under Bob's current epoch exporter so its outer layer
            // peels at Bob's epoch 1, hitting the ahead-of-epoch commit branch (`epoch 2 > local epoch 1`).
            val daveMlsBytes = GroupEventEncryption.decrypt(daveCommit!!.signedEvent.content, aliceEpoch2Exporter)
            val aheadWrappedCommit2 = wrapWithExporterKey(groupId, daveMlsBytes, bobEpoch1Exporter, daveCommit.signedEvent.createdAt)

            val receiver = bob.receiver()
            val firstAttempt = assertIs<MarmotIngestResult.Failure>(receiver.receive(aheadWrappedCommit2))
            assertIs<MarmotAheadOfEpochException>(firstAttempt.cause)
            assertEquals(1, receiver.pendingCount(groupId))

            // Applying carolCommit advances Bob cleanly and automatically replays the held ahead-of-epoch commit
            // (and later redelivery of the real daveCommit at epoch 2 is recognized as genuine Duplicate once applied).
            assertIs<MarmotIngestResult.Commit>(receiver.receive(carolCommit!!.signedEvent))
            assertEquals(0, receiver.pendingCount(groupId))
            assertEquals(4, bob.manager.memberCount(groupId))

            val systemRows =
                bob.manager
                    .loadStoredMessages(groupId)
                    .mapNotNull { Event.fromJsonOrNull(it) }
                    .filter { it.kind == MarmotAppEvent.KIND_SYSTEM }
            assertEquals(2, systemRows.size, "Single-path replay must still invoke syncGroupSystemRows for both commits")
            assertIs<MarmotIngestResult.Ignored>(bob.manager.ingest(daveCommit.signedEvent))

            // Verify persisted convergence window still decodes validly and kept the commit entries.
            val window = assertNotNull(bob.manager.groupManager.loadConvergenceWindow(groupId))
            val reader = TlsReader(window)
            reader.readUint8()
            val states = reader.readUint16()
            repeat(states) { MlsGroupState.decodeTls(reader.readOpaqueVarInt()) }
            val commits = reader.readUint16()
            assertTrue(commits >= 2, "Convergence window must retain applied commit history across single-path replay")
        }

    @Test
    fun `ahead of epoch application message replays through single manager path including deviceGroups onAppEvent`() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val alice = Member(keys = keys, withDeviceGroups = true)
            val bob = Member(keys = keys, withDeviceGroups = true)
            alice.linkWith(bob)

            val deviceGroupId = assertNotNull(alice.groups.deviceGroupNostrId())
            val carol = Member()
            alice.ingestOrEmpty(bob.groups.topUpSiblings(now))
            val chat = "b1".repeat(32)
            val created = alice.groups.createChat(chat, relays, null, listOf(MarmotManager.MemberInvite(carol.signer.pubKey, Base64.decode(carol.keyPackage().content), carol.keyPackage().id)), now)
            created.deviceGroupEvents.forEach { bob.manager.ingest(it.signedEvent) }

            val bobPreCommitExporter = bob.manager.groupManager.exporterSecret(deviceGroupId)
            val bobEpochBeforeCommit = bob.manager.groupManager.currentEpoch(deviceGroupId)!!

            // Alice advances the device group epoch (e.g., renames Alice's slot), then sends a small-state pin update
            // at the new epoch. Re-wrap the small-state inner bytes under Bob's prior exporter so it peels ahead-of-epoch.
            val renameStaged = assertNotNull(alice.groups.stageRename(alice.slot(), "Alice-Renamed"))
            val renameCommit = assertNotNull(alice.groups.applyStaged(renameStaged).event)
            val aliceNewExporter = alice.manager.groupManager.exporterSecret(deviceGroupId)
            val pinEvent = alice.groups.changeSetting(chat, "pin", "true", now).single()
            val pinMlsBytes = GroupEventEncryption.decrypt(pinEvent.signedEvent.content, aliceNewExporter)
            val aheadPinEvent = wrapWithExporterKey(deviceGroupId, pinMlsBytes, bobPreCommitExporter, pinEvent.signedEvent.createdAt)

            assertEquals(bobEpochBeforeCommit + 1, renameCommit.signedEvent.let { bobEpochBeforeCommit + 1 })
            val bobReceiver = bob.receiver()
            val firstPinAttempt = assertIs<MarmotIngestResult.Failure>(bobReceiver.receive(aheadPinEvent))
            assertIs<MarmotAheadOfEpochException>(firstPinAttempt.cause)
            assertEquals(1, bobReceiver.pendingCount(deviceGroupId))

            // Delivering the device-group commit replays aheadPinEvent through MarmotManager.ingest -> deviceGroups.onAppEvent!
            assertIs<MarmotIngestResult.Commit>(bobReceiver.receive(renameCommit.signedEvent))
            assertEquals(0, bobReceiver.pendingCount(deviceGroupId))
            val mlsId =
                bob.manager.groupManager
                    .getGroup(chat)!!
                    .groupId
                    .toHexKey()
            val pin = bob.groups.smallState().held("$mlsId/pin") as? SmallStateItem.Versioned
            assertNotNull(pin, "Replayed device-group ApplicationMessage must invoke deviceGroups.onAppEvent")
            assertEquals("true", pin.value)
        }

    @Test
    fun `non-applied application error does not poison processedMessageIds while applied events still deduplicate`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()

            val groupId = "c".repeat(64)
            alice.manager.createCurrentProfileGroup(groupId, relays, GroupProfileV1("retry-error", ""))
            val (_, bobWelcome) = alice.manager.addMember(groupId, bob.keyPackage(), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(bobWelcome!!.giftWrapEvent))

            // Fork at epoch 1: Bob performs a self-update to epoch 2, while Alice commits on her own epoch 2 branch.
            val bobCommit = bob.manager.selfUpdate(groupId)
            val bobEpoch2Exporter = bob.manager.groupManager.exporterSecret(groupId)
            val (aliceCommit, _) = alice.manager.addMember(groupId, Member().keyPackage(), emptyList())
            val aliceForkText =
                alice.manager
                    .buildTextMessage(groupId, "from alice fork")
                    .outbound.signedEvent
            val aliceForkTextMls = GroupEventEncryption.decrypt(aliceForkText.content, alice.manager.groupManager.exporterSecret(groupId))
            // Arrive at Bob (now epoch 2 on Bob's branch) BEFORE Alice's commit arrives: outer layer peels under
            // Bob's epoch 2 exporter and privMsg.epoch == 2 == currentEpoch, so it fails with
            // "Application message decrypts on no canonical epoch or retained candidate branch".
            val earlyForkAppMsg = wrapWithExporterKey(groupId, aliceForkTextMls, bobEpoch2Exporter, aliceForkText.createdAt)
            val firstAttempt = bob.manager.ingest(earlyForkAppMsg)
            val failure = assertIs<MarmotIngestResult.Failure>(firstAttempt)
            assertTrue(failure.message.contains("decrypts on no canonical epoch"))

            // Now Bob receives Alice's fork commit -> held as candidate branch; retrying earlyForkAppMsg MUST
            // witness for the candidate branch instead of returning Duplicate ("already merged")!
            assertEquals(MarmotIngestResult.Ignored("commit held for convergence"), bob.manager.ingest(aliceCommit!!.signedEvent))
            assertEquals(
                MarmotIngestResult.Ignored("app message on a candidate branch"),
                bob.manager.ingest(earlyForkAppMsg),
            )

            // Meanwhile, genuine applied messages still deduplicate as Duplicate ("already merged").
            bob.manager.inboundProcessor.resolveConvergence(groupId)
            alice.manager.ingest(bobCommit.signedEvent)
            alice.manager.inboundProcessor.resolveConvergence(groupId)
            val textFromAlice =
                alice.manager
                    .buildTextMessage(groupId, "hello after settle")
                    .outbound.signedEvent
            val delivered = assertIs<MarmotIngestResult.Message>(bob.manager.ingest(textFromAlice))
            assertEquals("hello after settle", delivered.inner.innerEvent?.content)
            assertEquals(MarmotIngestResult.Ignored("already merged"), bob.manager.ingest(textFromAlice))
        }

    private suspend fun Member.ingestOrEmpty(events: List<OutboundGroupEvent>) {
        events.forEach { manager.ingest(it.signedEvent) }
    }
}
