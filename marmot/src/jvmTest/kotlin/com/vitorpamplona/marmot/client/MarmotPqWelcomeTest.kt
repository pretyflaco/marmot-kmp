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

import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.crypto.xwing.XWingKeyPair
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip59Giftwrap.seals.SealEvent
import com.vitorpamplona.quartz.nip59Giftwrap.wraps.GiftWrapEvent
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `0x8014` end to end: a KeyPackage carries an X-Wing wrap key, the inviter seals its Welcome as
 * kind 442 under it, and the invitee opens it with the key it kept (`transports/nostr.md`,
 * "Post-quantum Welcome outer envelope").
 */
class MarmotPqWelcomeTest {
    private val nostrGroupId = "4".repeat(64)

    private class Member(
        key: KeyPair = KeyPair(),
    ) {
        val signer = NostrSignerInternal(key)
        val store = SnapshotStateStore()
        val messages = SnapshotMessageStore()
        val bundles = SnapshotBundleStore()
        var manager = build()
        val pubKey get() = signer.pubKey

        fun build() = MarmotManager(signer, store, messages, bundles, publisher = ACCEPTING_RELAY)

        suspend fun restart() {
            manager = build()
            manager.restoreAll()
        }
    }

    private suspend fun founded(alice: Member) {
        alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("pq", ""))
    }

    /** The kind of the rumor inside [wrap], as [recipient] unwraps it, and the seal's and rumor's authors. */
    private suspend fun rumorOf(
        wrap: GiftWrapEvent,
        recipient: Member,
    ): Triple<Int, SealEvent, Event> {
        val seal = wrap.unwrapOrNull(recipient.signer) as SealEvent
        val rumor = seal.unsealed(seal.unsealRumorThrowing(recipient.signer))
        return Triple(rumor.kind, seal, rumor)
    }

    @Test
    fun `a published KeyPackage carries a valid wrap key and advertises it`() =
        runBlocking<Unit> {
            val bob = Member()
            val event = bob.manager.generateKeyPackageEvent(relays = emptyList())
            val keyPackage = KeyPackageUtils.decodeKeyPackage(Base64.decode(event.keyPackageBase64()))
            assertIs<NostrWelcomeWrapKeyV1.Presence.Present>(NostrWelcomeWrapKeyV1.presenceIn(keyPackage))
            assertTrue(NostrWelcomeWrapKeyV1.isAdvertised(keyPackage))
            assertTrue(KeyPackageUtils.isCryptographicallyValid(event))
        }

    @Test
    fun `the invite goes out as kind 442 and the invitee joins`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            founded(alice)
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            val delivery = welcomes.single()

            val (kind, seal, rumor) = rumorOf(delivery.giftWrapEvent, bob)
            assertEquals(MarmotPqWelcomeV1.KIND, kind)
            // An ephemeral seal: neither the inviter's key nor the wrap's, and no tags anywhere inside.
            assertNotEquals(alice.pubKey, seal.pubKey)
            assertNotEquals(delivery.giftWrapEvent.pubKey, seal.pubKey)
            assertEquals(seal.pubKey, rumor.pubKey)
            assertTrue(seal.tags.isEmpty())
            assertTrue(rumor.tags.isEmpty())
            assertTrue(Base64.decode(rumor.content).size >= MarmotPqWelcomeV1.MIN_SIZE)

            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(delivery.giftWrapEvent))
            assertTrue(bob.manager.isMember(nostrGroupId))
            assertEquals(alice.manager.groupEpoch(nostrGroupId), bob.manager.groupEpoch(nostrGroupId))
        }

    @Test
    fun `the wrap key survives a restart`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            founded(alice)
            val keyPackage = bob.manager.generateKeyPackageEvent(relays = emptyList())
            bob.restart()
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(keyPackage), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
        }

    @Test
    fun `a batched add seals each invitee only its own secrets`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            founded(alice)
            val (_, welcomes) =
                alice.manager.addMembers(
                    nostrGroupId,
                    listOf(bob.manager.generateKeyPackageEvent(relays = emptyList()), carol.manager.generateKeyPackageEvent(relays = emptyList())),
                    emptyList(),
                )
            for (m in listOf(bob, carol)) {
                val delivery = welcomes.first { it.recipientPubKey == m.pubKey }
                assertIs<MarmotIngestResult.JoinedGroup>(m.manager.ingest(delivery.giftWrapEvent))
            }
        }

    @Test
    fun `a Welcome sealed for another device is dropped without touching the KeyPackage`() =
        runBlocking<Unit> {
            val alice = Member()
            val bobKey = KeyPair()
            val bobPhone = Member(bobKey)
            val bobLaptop = Member(bobKey)
            founded(alice)
            // The laptop holds its own KeyPackage, so it has a wrap key that does not open the phone's Welcome.
            val laptopKeyPackage = bobLaptop.manager.generateKeyPackageEvent(relays = emptyList())
            val (_, welcomes) = alice.manager.addMembers(nostrGroupId, listOf(bobPhone.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            val wrap = welcomes.single().giftWrapEvent

            val result = bobLaptop.manager.ingest(wrap)
            assertIs<MarmotIngestResult.Failure>(result)
            assertTrue(result.message.contains("No matching KeyPackageBundle"), result.message)
            assertFalse(bobLaptop.manager.isMember(nostrGroupId))
            // Terminal: the same wrap is not re-tried.
            assertIs<MarmotIngestResult.Ignored>(bobLaptop.manager.ingest(wrap))

            // The laptop's own KeyPackage is still usable afterwards.
            val (_, second) = alice.manager.addMembers(nostrGroupId, listOf(laptopKeyPackage), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bobLaptop.manager.ingest(second.single().giftWrapEvent))
        }

    @Test
    fun `a KeyPackage without a wrap key still gets a kind 444 Welcome`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            founded(alice)
            val bundle =
                CurrentProfileGroupFactory.createKeyPackage(
                    bob.signer,
                    true,
                    MlsCiphersuite.DEFAULT,
                    CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
                    false,
                    null,
                ) { emptyList() }
            assertIs<NostrWelcomeWrapKeyV1.Presence.Absent>(NostrWelcomeWrapKeyV1.presenceIn(bundle.keyPackage))
            val (_, delivery) = alice.manager.addMember(nostrGroupId, bob.pubKey, bundle.keyPackage.toTlsBytes(), "5".repeat(64), emptyList())
            val (kind, _, _) = rumorOf(delivery!!.giftWrapEvent, bob)
            assertEquals(444, kind)
        }

    @Test
    fun `an invalid wrap key fails closed instead of downgrading`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            founded(alice)
            val epoch = alice.manager.groupEpoch(nostrGroupId)
            // A low-order X25519 half (u = 0): the KeyPackage is signed and well formed, its 0x8014 entry is not.
            val good = XWing.generateKeyPair()
            val badPublic = good.publicKey.copyOf().also { it.fill(0, 1184, 1216) }
            val bundle =
                CurrentProfileGroupFactory.createKeyPackage(
                    bob.signer,
                    true,
                    MlsCiphersuite.DEFAULT,
                    CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
                    false,
                    XWingKeyPair(good.privateKey, badPublic),
                ) { emptyList() }
            assertIs<NostrWelcomeWrapKeyV1.Presence.Invalid>(NostrWelcomeWrapKeyV1.presenceIn(bundle.keyPackage))
            assertFailsWith<Exception> {
                alice.manager.addMember(nostrGroupId, bob.pubKey, bundle.keyPackage.toTlsBytes(), "6".repeat(64), emptyList())
            }
            assertEquals(epoch, alice.manager.groupEpoch(nostrGroupId))
            assertEquals(listOf(alice.pubKey), alice.manager.memberPubkeys(nostrGroupId).map { it.pubkey })
        }

    @Test
    fun `the component lists name 0x8014 and the private KeyPackage does not carry it`() {
        assertTrue(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 in CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
        runBlocking {
            val signer = NostrSignerInternal(KeyPair())
            val bundle =
                CurrentProfileGroupFactory.createKeyPackage(
                    signer,
                    false,
                    MlsCiphersuite.DEFAULT,
                    CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
                ) { emptyList() }
            // Without a key the leaf does not list it: a listing without the entry is one inviters reject.
            assertFalse(NostrWelcomeWrapKeyV1.isAdvertised(bundle.keyPackage))
            assertNull(
                AppDataDictionary
                    .fromExtensions(bundle.keyPackage.extensions)
                    ?.get(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1),
            )
        }
    }
}
