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

import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceTagV1
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.PairingDelivery
import com.vitorpamplona.marmot.features.devicePairing.PairingMessage
import com.vitorpamplona.marmot.groups.MlsGroupManager
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * An account's device group on the post-quantum suite `0x0020`: its ciphersuite is the confirmed
 * KeyPackage's (`features/device-group.md`, "Before answering"), so a link of a `0x0020` KeyPackage
 * founds it on `0x0020`, with an ML-DSA-44 leaf, and both devices end with the same epoch and
 * roster. A device group of another suite refuses the KeyPackage.
 */
class DeviceGroupPostQuantumTest {
    private val now = 1_800_000_000L
    private val keys = KeyPair()
    private val laptopSlot = "1a".repeat(32)
    private val phoneSlot = "2b".repeat(32)
    private val pq = MlsCiphersuite.PQ
    private val suites = listOf(MlsCiphersuite.DEFAULT.id, pq.id)

    private inner class Device(
        val slot: String,
    ) {
        val signer = NostrSignerInternal(keys)
        val groups = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.DEVICE_GROUP_SUPPORTED_COMPONENTS).also { it.supportedCiphersuites = suites }
        val trust = InMemoryDeviceGroupTrustStore()
        val deviceGroups = MarmotDeviceGroupManager(signer, groups, trust, slot, listOf("wss://relay.invalid"))
    }

    private suspend fun pair(
        laptop: Device,
        phone: Device,
        suite: MlsCiphersuite,
    ): Pair<ConfirmedLink, KeyPackageBundle> {
        val bundle = CurrentProfileGroupFactory.createKeyPackage(phone.signer, false, suite, CurrentProfileGroupFactory.DEVICE_GROUP_SUPPORTED_COMPONENTS, false, null, suites) { emptyList() }
        val kpRef = bundle.keyPackage.reference().toHexKey()
        val kpEvent = "e7".repeat(32)
        val newDevice = NewDevicePairing.start(phone.signer.pubKey, kpEvent, kpRef, now)
        val existing = ExistingDevicePairing(phone.signer.pubKey, laptop.slot)

        suspend fun hop(
            m: PairingMessage,
            from: Device,
            to: Device,
        ) = assertNotNull(PairingDelivery.unwrap(PairingDelivery.wrap(m, from.signer, now), to.signer)).message

        existing.receive(hop(newDevice.requestMessage, phone, laptop), now, now)
        val answer = existing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kpEvent, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(hop(answer, laptop, phone), now)).reveal
        existing.receive(hop(reveal, phone, laptop), now, now)
        val (groupId, signatureKey) = laptop.deviceGroups.confirmTarget(suite)
        newDevice.receive(hop(existing.confirmLink(newDevice.sessionId, groupId, signatureKey, now), laptop, phone), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        phone.deviceGroups.recordLink(linked.link, now)
        val done = assertIs<ExistingDevicePairing.Event.Linked>(existing.receive(hop(linked.confirm, phone, laptop), now, now))
        return done.link to bundle
    }

    @Test
    fun aPostQuantumLinkFoundsThePostQuantumDeviceGroup() =
        runBlocking<Unit> {
            val laptop = Device(laptopSlot)
            val phone = Device(phoneSlot)
            val (link, bundle) = pair(laptop, phone, pq)
            assertEquals(pq.id, bundle.keyPackage.cipherSuite)
            // ML-DSA-44: a 1312-byte public key names the founder's leaf in the Confirm.
            assertEquals(1312 * 2, link.welcomeSenderKey.length)

            val founding = laptop.deviceGroups.approve(link, bundle.keyPackage.toTlsBytes(), phoneSlot, "Phone", now)
            laptop.deviceGroups.applyStaged(founding)
            val nostrId = founding.nostrGroupId
            assertEquals(nostrId, phone.deviceGroups.joinLinkWelcome(assertNotNull(founding.welcomeBytes), bundle, now))

            val first = phone.deviceGroups.stageFirstCommit()
            laptop.deviceGroups.processCommit(nostrId, first.framedCommitBytes)
            phone.deviceGroups.applyStaged(first)

            val laptopGroup = laptop.groups.getGroup(nostrId)!!
            val phoneGroup = phone.groups.getGroup(nostrId)!!
            assertEquals(pq.id, laptopGroup.cipherSuite.id)
            assertEquals(pq.id, phoneGroup.cipherSuite.id)
            assertEquals(laptopGroup.epoch, phoneGroup.epoch)
            assertContentEquals(laptopGroup.epochAuthenticator, phoneGroup.epochAuthenticator)
            for (device in listOf(laptop, phone)) {
                assertEquals(setOf(DeviceTagV1.Claim.Device(laptopSlot), DeviceTagV1.Claim.Device(phoneSlot)), device.deviceGroups.claims(nostrId).toSet())
            }
            // Both leaves list both suites, so chats may run on 0x0020 too.
            for (i in 0 until laptopGroup.view().leafCount) {
                assertTrue(
                    pq.id in
                        laptopGroup
                            .view()
                            .leafNode(i)!!
                            .capabilities.ciphersuites,
                )
            }
            assertEquals(suites, laptop.deviceGroups.chatCiphersuites())
            assertEquals("hi", laptopGroup.decrypt(phoneGroup.encrypt("hi".encodeToByteArray())).content.decodeToString())
        }

    @Test
    fun aClassicalLinkStillFoundsAClassicalDeviceGroup() =
        runBlocking<Unit> {
            val laptop = Device(laptopSlot)
            val phone = Device(phoneSlot)
            val (link, bundle) = pair(laptop, phone, MlsCiphersuite.DEFAULT)
            val founding = laptop.deviceGroups.approve(link, bundle.keyPackage.toTlsBytes(), phoneSlot, "Phone", now)
            laptop.deviceGroups.applyStaged(founding)
            assertEquals(
                1,
                laptop.groups
                    .getGroup(founding.nostrGroupId)!!
                    .cipherSuite.id,
            )
            phone.deviceGroups.joinLinkWelcome(assertNotNull(founding.welcomeBytes), bundle, now)
            assertEquals(
                1,
                phone.groups
                    .getGroup(founding.nostrGroupId)!!
                    .cipherSuite.id,
            )
            // A post-quantum KeyPackage cannot join a classical device group.
            assertFails { laptop.deviceGroups.confirmTarget(pq) }
            // ...so a request with a 0x0020 KeyPackage is one to end as cannot_link before answering.
            assertFalse(laptop.deviceGroups.canLink(pq))
            assertTrue(laptop.deviceGroups.canLink(MlsCiphersuite.DEFAULT))
        }
}
