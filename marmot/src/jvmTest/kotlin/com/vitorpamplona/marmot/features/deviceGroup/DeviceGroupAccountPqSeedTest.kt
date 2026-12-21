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

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqIdentity
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqSeedStore
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.InMemoryAccountPqSeedStore
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.groups.MarmotGroupReInitializedException
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random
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
 * The account post-quantum seed transfer (kind 478, `account-identity-proof-v3.md` "Account seed
 * transfer", MDK `marmot-app/src/client/account_pq_seed.rs`), in process through `MarmotManager`:
 * a linked device takes its linker's seed in a `0x0020` device group, then its KeyPackages and
 * leaves under the old key are stale; every refusal (malformed, tagged, classical group, founder,
 * wrong sender, wrong key, an unavailable store) keeps the device's own key; the repeat schedule;
 * the hold on private KeyPackages; a chain converging on the founder's key.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupAccountPqSeedTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")
    private val pq = MlsCiphersuite.PQ
    private val suites = listOf(MlsCiphersuite.DEFAULT.id, pq.id)

    /** A seed store that can be made to fail, as a locked keyring does. */
    private class FlakySeedStore : AccountPqSeedStore {
        val inner = InMemoryAccountPqSeedStore()
        var broken = false

        override suspend fun load(account: HexKey): ByteArray? {
            if (broken) throw IllegalStateException("keyring locked")
            return inner.load(account)
        }

        override suspend fun save(
            account: HexKey,
            seed: ByteArray,
        ) {
            if (broken) throw IllegalStateException("keyring locked")
            inner.save(account, seed)
        }

        override suspend fun delete(account: HexKey) = inner.delete(account)
    }

    private inner class Device(
        keys: KeyPair,
        postQuantum: Boolean = true,
    ) {
        val signer = NostrSignerInternal(keys)
        val seeds = FlakySeedStore()
        val published = mutableListOf<Event>()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher = { event, _ ->
                    published += event
                    true
                },
                deviceGroupConfig = MarmotDeviceGroupConfig(InMemoryDeviceGroupTrustStore(), InMemoryPrivateKeyPackageStore(), relays),
            ).also {
                it.supportedCiphersuites = if (postQuantum) suites else listOf(MlsCiphersuite.DEFAULT.id)
                it.pqIdentity = AccountPqIdentity(seeds, signer.pubKey)
                it.pqKeyChangeRefreshWindowSecs = 0
            }
        val groups get() = manager.deviceGroups!!

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun key(): ByteArray = manager.pqIdentity!!.keyPair().publicKey

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }

        /** A device-group app event this device sends as it pleases, for the refusal cases. */
        suspend fun crafted(
            kind: Int,
            content: String,
            tags: List<Array<String>> = emptyList(),
        ): OutboundGroupEvent {
            val rumor = RumorAssembler.assembleRumor<Event>(signer.pubKey, eventTemplate<Event>(kind = kind, description = content, createdAt = now) { tags.forEach { add(it) } })
            return manager.buildGroupMessage(checkNotNull(groups.deviceGroupNostrId()), rumor)
        }

        /** The commits this device published since [from]. */
        fun commitsSince(from: Int): List<Event> = published.drop(from).filter { it.kind == 445 }
    }

    private suspend fun link(
        existing: Device,
        joining: Device,
        label: String,
        suite: MlsCiphersuite = pq,
    ) {
        joining.groups.start()
        val primary = joining.manager.generateKeyPackageEvent(relays = emptyList())
        val kp: KeyPackageEvent = if (suite == MlsCiphersuite.DEFAULT) primary else joining.manager.generateKeyPackageEvent(emptyList(), suite)
        val kpBytes = Base64.decode(kp.content)
        val kpRef = KeyPackageUtils.decodeKeyPackage(kpBytes).reference().toHexKey()
        val account = joining.signer.pubKey
        val newDevice = NewDevicePairing.start(account, kp.id, kpRef, now)
        val pairing = ExistingDevicePairing(account, existing.slot())
        pairing.receive(newDevice.requestMessage, now, now)
        val answer = pairing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kp.id, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(answer, now)).reveal
        pairing.receive(reveal, now, now)
        val (groupId, key) = existing.groups.confirmTarget(suite)
        newDevice.receive(pairing.confirmLink(newDevice.sessionId, groupId, key, now), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        joining.groups.recordLink(linked.link, now)
        val confirmed: ConfirmedLink = assertIs<ExistingDevicePairing.Event.Linked>(pairing.receive(linked.confirm, now, now)).link
        val staged = existing.groups.approve(confirmed, kpBytes, joining.slot(), label, now)
        val applied = existing.groups.applyStaged(staged)
        assertIs<MarmotIngestResult.JoinedGroup>(joining.manager.ingest(assertNotNull(applied.welcome).giftWrapEvent))
        applied.event?.let { add -> others(existing, joining).forEach { it.manager.ingest(add.signedEvent) } }
        val first = assertNotNull(joining.groups.applyStaged(joining.groups.stageFirstCommit()).event)
        (all - joining).forEach { it.manager.ingest(first.signedEvent) }
    }

    private val all = mutableListOf<Device>()

    private fun others(vararg not: Device) = all.filter { it !in not }

    private fun device(
        keys: KeyPair,
        postQuantum: Boolean = true,
    ) = Device(keys, postQuantum).also { all.add(it) }

    /** Founder A and B, which A linked, on a `0x0020` (or, with [postQuantum] false, `0x0001`) device group. */
    private suspend fun linkedPair(postQuantum: Boolean = true): Pair<Device, Device> {
        val keys = KeyPair()
        val a = device(keys, postQuantum)
        val b = device(keys, postQuantum)
        a.groups.start()
        link(a, b, "B", if (postQuantum) pq else MlsCiphersuite.DEFAULT)
        return a to b
    }

    /** Publishes [sends] the way the app does: B reads them, A records the relay's acceptance. */
    private suspend fun deliver(
        from: Device,
        sends: List<MarmotDeviceGroupManager.AccountPqSeedSend>,
        at: Long = now,
    ) {
        for (send in sends) {
            others(from).forEach { it.manager.ingest(send.event.signedEvent) }
            from.groups.accountPqSeedSent(send.slot, at)
        }
    }

    /** [device] refreshes its stale leaves; every other device reads the Commits. */
    private suspend fun refreshLeaves(device: Device): List<HexKey> {
        val mark = device.published.size
        val refreshed = device.manager.refreshStaleLeaves(now)
        device.commitsSince(mark).forEach { commit -> others(device).forEach { it.manager.ingest(commit) } }
        return refreshed
    }

    // ---- the codec ---------------------------------------------------------------------------------

    private val to = "01".repeat(32)
    private val seedHex = "a7".repeat(32)

    @Test
    fun theContentIsMdksBytesAndOnlyTheExactFormDecodes() {
        val transfer = AccountPqSeedTransfer(to, ByteArray(32) { 0xa7.toByte() })
        assertEquals("""{"v":1,"to":"$to","seed":"$seedHex"}""", transfer.content())
        val decoded = assertNotNull(AccountPqSeedTransfer.parse(transfer.content()))
        assertEquals(to, decoded.to)
        assertContentEquals(ByteArray(32) { 0xa7.toByte() }, decoded.seed)
        // Field order is insignificant.
        assertNotNull(AccountPqSeedTransfer.parse("""{"seed":"$seedHex","to":"$to","v":1}"""))
        // The seed never shows in a log line.
        assertFalse(seedHex in transfer.toString())

        val upper = seedHex.uppercase()
        for (malformed in listOf(
            """{"v":2,"to":"$to","seed":"$seedHex"}""",
            """{"v":1,"to":"$to","seed":"$upper"}""",
            """{"v":1,"to":"$to","seed":"0x${seedHex.drop(2)}"}""",
            """{"v":1,"to":"$to","seed":"${seedHex.take(62)}"}""",
            """{"v":1,"to":"$to","seed":"${seedHex}00"}""",
            """{"v":1,"to":"$to","seed":"$seedHex","pq":"00"}""",
            """{"v":1,"to":"$to","to":"$to","seed":"$seedHex"}""",
            """{"v":1,"to":"$to"}""",
            """{"v":1.0,"to":"$to","seed":"$seedHex"}""",
            """{"v":"1","to":"$to","seed":"$seedHex"}""",
            """{"v":01,"to":"$to","seed":"$seedHex"}""",
            """{"v":1,"to":"${"ab".repeat(32).uppercase()}","seed":"$seedHex"}""",
            """{"v":1,"to":1,"seed":"$seedHex"}""",
            """[{"v":1,"to":"$to","seed":"$seedHex"}]""",
            "",
            "not json",
        )) {
            assertNull(AccountPqSeedTransfer.parse(malformed), malformed)
        }
    }

    @Test
    fun theKindIsADeviceGroupKind() {
        assertEquals(478, MarmotDeviceGroupKinds.ACCOUNT_PQ_SEED)
        assertTrue(MarmotDeviceGroupKinds.isDeviceGroupKind(478))
    }

    // ---- sending and taking ------------------------------------------------------------------------

    @Test
    fun aLinkedDeviceTakesItsLinkersKeyAndTheRepeatsStopOnceItsLeafCarriesIt() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val deviceGroup = assertNotNull(a.groups.deviceGroupNostrId())
            assertTrue(a.groups.isPostQuantumDeviceGroup())
            val accountKey = a.key()
            assertFalse(b.key().contentEquals(accountKey), "each device starts with a key of its own")
            val bKeyPackagesBefore = b.manager.replaceStaleKeyPackages(emptyList())
            assertTrue(bKeyPackagesBefore.isEmpty(), "nothing stale before the transfer")

            val sends = a.groups.accountPqSeedSendsDue(now)
            assertEquals(listOf(b.slot()), sends.map { it.slot })
            deliver(a, sends)
            assertContentEquals(accountKey, b.key(), "B took A's key")
            assertNull(b.groups.lastSeedRefusal)
            // The seed is never stored or shown as a message.
            assertTrue(b.manager.loadStoredMessages(deviceGroup).isEmpty())
            assertTrue(b.manager.accountPqKeyAdoptedAt.value > 0)

            // Everything under B's old key is stale: its KeyPackages (every suite) and its leaves.
            // (The 0x0020 KeyPackage the link consumed is not stock any more, so this is B's primary
            // and whatever secondary it holds.)
            val replaced = b.manager.replaceStaleKeyPackages(emptyList())
            assertTrue(replaced.isNotEmpty(), "B's KeyPackages under its old key are replaced")
            for (kp in replaced) {
                val decoded = KeyPackageUtils.decodeKeyPackage(Base64.decode(kp.content))
                val suite = assertNotNull(MlsCiphersuite.fromId(decoded.cipherSuite))
                assertContentEquals(accountKey, AccountIdentityProofs.verifiedPqPubKey(decoded.leafNode, suite))
            }
            assertTrue(b.manager.replaceStaleKeyPackages(emptyList()).none { kp -> kp.dTag() in replaced.map { it.dTag() } }, "and stay replaced")
            // Until B's device-group leaf carries the key, A repeats an hour later.
            assertTrue(a.groups.accountPqSeedSendsDue(now + 60).isEmpty())
            assertEquals(listOf(b.slot()), a.groups.accountPqSeedSendsDue(now + 3600).map { it.slot })
            assertEquals(listOf(deviceGroup), refreshLeaves(b))
            val status = assertNotNull(a.groups.accountPqSeedStatus(now))
            assertEquals(status.leafKeyHashes[a.slot()], status.leafKeyHashes[b.slot()])
            assertTrue(a.groups.accountPqSeedSendsDue(now + 3600).isEmpty(), "B's leaf carries the key: no more repeats")
            assertTrue(a.groups.accountPqSeedRepeats().isEmpty())
            val bStatus = assertNotNull(b.groups.accountPqSeedStatus(now))
            assertEquals(a.slot(), bStatus.linker)
            assertTrue(bStatus.sharedByLinker)
            assertTrue(bStatus.holdsAccountKey)
            // A second, identical seed changes nothing.
            val stored = b.seeds.inner.load(b.signer.pubKey)
            b.manager.pqIdentity!!.replaceSeed(assertNotNull(stored))
            assertContentEquals(accountKey, b.key())
        }

    @Test
    fun theRepeatsBackOffFromAnHourToADay() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val slot = b.slot()
            // B is not reading: its store is locked, so it never takes the seed.
            b.seeds.broken = true
            var t = now
            for (wait in listOf(3600L, 4 * 3600L, 16 * 3600L, 24 * 3600L, 24 * 3600L)) {
                assertEquals(listOf(slot), a.groups.accountPqSeedSendsDue(t).map { it.slot })
                deliver(a, a.groups.accountPqSeedSendsDue(t), t)
                assertTrue(a.groups.accountPqSeedSendsDue(t + wait - 1).isEmpty(), "nothing before $wait s")
                t += wait
            }
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.STORE_UNAVAILABLE, b.groups.lastSeedRefusal)
            // A send no relay took is not recorded: it goes again on the next pass.
            assertEquals(listOf(slot), a.groups.accountPqSeedSendsDue(t).map { it.slot })
            assertEquals(listOf(slot), a.groups.accountPqSeedSendsDue(t).map { it.slot })
        }

    @Test
    fun aSeedTheStoreCannotTakeIsDroppedAndTheRepeatFinishesTheSwitch() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val own = b.key()
            b.seeds.broken = true
            deliver(a, a.groups.accountPqSeedSendsDue(now))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.STORE_UNAVAILABLE, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key(), "nothing changed")
            b.seeds.broken = false
            deliver(a, a.groups.accountPqSeedSendsDue(now + 3600), now + 3600)
            assertContentEquals(a.key(), b.key())
        }

    // ---- refusals -----------------------------------------------------------------------------------

    private suspend fun seedOf(device: Device): ByteArray = assertNotNull(device.seeds.inner.load(device.signer.pubKey))

    @Test
    fun malformedAndTaggedSeedsAreRefused() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val own = b.key()
            val good = AccountPqSeedTransfer(b.slot(), seedOf(a)).content()
            b.ingest(listOf(a.crafted(478, good.replace("\"v\":1", "\"v\":1.0"))))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.MALFORMED, b.groups.lastSeedRefusal)
            b.ingest(listOf(a.crafted(478, good, listOf(arrayOf("t", "x")))))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.TAGGED, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key())
            // A seed addressed to another slot is ignored without a refusal.
            b.ingest(listOf(a.crafted(478, AccountPqSeedTransfer("cd".repeat(32), seedOf(a)).content())))
            assertContentEquals(own, b.key())
            // The real one is still taken.
            b.ingest(listOf(a.crafted(478, good)))
            assertContentEquals(a.key(), b.key())
        }

    @Test
    fun aSeedForAnotherKeyThanTheLinkersLeafIsRefused() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val own = b.key()
            b.ingest(listOf(a.crafted(478, AccountPqSeedTransfer(b.slot(), Random.nextBytes(32)).content())))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.KEY_MISMATCH, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key())
        }

    @Test
    fun theFounderTakesNoSeedEvenOneItsLinkedDevicesLeafProves() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val own = a.key()
            // B sends A B's own seed, which B's leaf proves.
            a.ingest(listOf(b.crafted(478, AccountPqSeedTransfer(a.slot(), seedOf(b)).content())))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.FOUNDER_TAKES_NO_SEED, a.groups.lastSeedRefusal)
            assertContentEquals(own, a.key())
            // B, which does not hold the account's key yet, sends A nothing either.
            assertTrue(b.groups.accountPqSeedSendsDue(now).isEmpty())
        }

    @Test
    fun aSeedFromASiblingThatIsNotTheLinkerIsRefused() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = device(KeyPair(a.signer.keyPair.privKey!!))
            link(a, c, "C")
            // C sends B C's own seed: C is not B's linker.
            val own = b.key()
            b.ingest(listOf(c.crafted(478, AccountPqSeedTransfer(b.slot(), seedOf(c)).content())))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.SENDER_NOT_LINKER, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key())
            // Even with the right seed.
            b.ingest(listOf(c.crafted(478, AccountPqSeedTransfer(b.slot(), seedOf(a)).content())))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.SENDER_NOT_LINKER, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key())
            // A, the linker, sends to both.
            assertEquals(
                setOf(b.slot(), c.slot()),
                a.groups
                    .accountPqSeedSendsDue(now)
                    .map { it.slot }
                    .toSet(),
            )
        }

    @Test
    fun aClassicalDeviceGroupCarriesNoSeed() =
        runBlocking<Unit> {
            val (a, b) = linkedPair(postQuantum = false)
            assertFalse(a.groups.isPostQuantumDeviceGroup())
            assertEquals(
                MlsCipherSuite.DEFAULT.id,
                a.manager.groupManager
                    .getGroup(assertNotNull(a.groups.deviceGroupNostrId()))!!
                    .cipherSuite.id,
            )
            assertTrue(a.groups.accountPqSeedSendsDue(now).isEmpty())
            val own = b.key()
            b.ingest(listOf(a.crafted(478, AccountPqSeedTransfer(b.slot(), seedOf(a)).content())))
            assertEquals(MarmotDeviceGroupManager.SeedRefusal.CLASSICAL_DEVICE_GROUP, b.groups.lastSeedRefusal)
            assertContentEquals(own, b.key())
            assertNull(b.groups.accountPqSeedHoldUntil(now), "no hold in a classical device group")
            assertFalse(assertNotNull(b.groups.accountPqSeedStatus(now)).postQuantum)
        }

    @Test
    fun aSeedInAChatIsIgnored() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val chat = "c4".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("chat", ""))
            val rumor = RumorAssembler.assembleRumor<Event>(a.signer.pubKey, eventTemplate<Event>(kind = 478, description = AccountPqSeedTransfer(b.slot(), seedOf(a)).content(), createdAt = now) {})
            // Whether or not a chat lets it out, a seed never lands in a chat's message store.
            val sent = runCatching { a.manager.buildGroupMessage(chat, rumor) }
            assertTrue(sent.isSuccess || sent.exceptionOrNull() is IllegalArgumentException || sent.exceptionOrNull() is IllegalStateException)
            assertTrue(a.manager.loadStoredMessages(chat).none { Event.fromJsonOrNull(it)?.kind == 478 })
        }

    // ---- the hold --------------------------------------------------------------------------------

    @Test
    fun aNewDeviceHoldsItsPrivateKeyPackagesUntilItHasTheKeyOrAnHourPasses() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val until = assertNotNull(b.groups.accountPqSeedHoldUntil(now))
            assertEquals(
                b.groups
                    .roster()!!
                    .device(b.slot())!!
                    .linkedAt + MarmotDeviceGroupManager.SEED_HOLD_SECS,
                until,
            )
            assertTrue(b.groups.topUpSiblings(now).isEmpty(), "no private KeyPackage while held")
            // A's request gets no answer while held either.
            b.ingest(listOf(a.groups.requestKeyPackages(b.slot(), 5, now, pq)))
            @Suppress("DEPRECATION")
            assertTrue(b.groups.drainOutbox().isEmpty())
            // After the hour it issues under its own key.
            assertNull(b.groups.accountPqSeedHoldUntil(until))
            assertTrue(b.groups.topUpSiblings(until).isNotEmpty())
        }

    @Test
    fun takingTheKeyEndsTheHoldAndSiblingsGetFreshKeyPackages() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            // A issues B private KeyPackages under the account's key from the start.
            assertTrue(a.groups.topUpSiblings(now).isNotEmpty())
            deliver(a, a.groups.accountPqSeedSendsDue(now))
            assertNull(b.groups.accountPqSeedHoldUntil(now))
            val handOffs = b.groups.topUpSiblings(now)
            assertTrue(handOffs.isNotEmpty())
            a.ingest(handOffs)
            assertTrue(a.groups.heldFrom(b.slot(), now) > 0)
        }

    // ---- a chain ------------------------------------------------------------------------------------

    @Test
    fun aChainConvergesOnTheFoundersKey() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = device(KeyPair(a.signer.keyPair.privKey!!))
            // B links C before B has A's key.
            link(b, c, "C")
            // B does not pass on a key it is about to give up.
            assertTrue(b.groups.accountPqSeedSendsDue(now).isEmpty())
            deliver(a, a.groups.accountPqSeedSendsDue(now))
            assertContentEquals(a.key(), b.key())
            // Until B's leaf carries A's key, B still sends nothing.
            assertTrue(b.groups.accountPqSeedSendsDue(now).isEmpty())
            refreshLeaves(b)
            val toC = b.groups.accountPqSeedSendsDue(now)
            assertEquals(listOf(c.slot()), toC.map { it.slot })
            deliver(b, toC)
            assertContentEquals(a.key(), c.key())
            refreshLeaves(c)
            val hashes = assertNotNull(a.groups.accountPqSeedStatus(now)).leafKeyHashes
            assertEquals(3, hashes.size)
            assertEquals(1, hashes.values.toSet().size, "one key on every leaf")
            assertTrue(a.groups.accountPqSeedSendsDue(now + 3600).isEmpty())
            assertTrue(b.groups.accountPqSeedSendsDue(now + 3600).isEmpty())
        }

    @Test
    fun aLinkedDeviceThatLosesItsSeedGetsTheKeyAgain() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            deliver(a, a.groups.accountPqSeedSendsDue(now))
            refreshLeaves(b)
            // B's seed is lost: a fresh one, and its leaf shows it.
            b.seeds.inner.delete(b.signer.pubKey)
            b.manager.pqIdentity = AccountPqIdentity(b.seeds, b.signer.pubKey)
            assertNotEquals(a.key().toHexKey(), b.key().toHexKey())
            refreshLeaves(b)
            // A sees a differing leaf: due again at once, whatever the earlier repeat said.
            val again = a.groups.accountPqSeedSendsDue(now + 1)
            assertEquals(listOf(b.slot()), again.map { it.slot })
            deliver(a, again, now + 1)
            assertContentEquals(a.key(), b.key())
        }

    // ---- ReInit -----------------------------------------------------------------------------------

    @Test
    fun aDeviceGroupRefusesAReInit() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            val deviceGroup = assertNotNull(a.groups.deviceGroupNostrId())
            assertFailsWith<IllegalStateException> {
                a.manager.groupManager.stageOwn(deviceGroup) { clone ->
                    clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.DEFAULT, emptyList())
                    clone.commit()
                }
            }
        }

    @Test
    fun aChatThatTakesAReInitIsFrozen() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            val chat = "c9".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, GroupProfileV1("chat", ""))
            assertFalse(a.manager.isReInitialized(chat))
            val staged =
                a.manager.groupManager.stageOwn(chat) { clone ->
                    clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.DEFAULT, clone.view().extensions)
                    clone.commit()
                }
            a.manager.groupManager.installState(chat, staged.pendingState)
            assertTrue(a.manager.isReInitialized(chat))
            assertFailsWith<MarmotGroupReInitializedException> { a.manager.buildTextMessage(chat, "hello") }
            assertTrue(a.manager.refreshStaleLeaves(now).none { it == chat })
        }

    @Test
    fun theLeafRefreshAfterATransferIsJitteredWithinFifteenMinutes() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            b.manager.pqKeyChangeRefreshWindowSecs = MarmotManager.PQ_KEY_CHANGE_REFRESH_WINDOW_SECS
            deliver(a, a.groups.accountPqSeedSendsDue(now))
            val random = Random(42)
            val first = b.manager.refreshStaleLeaves(now, random)
            if (first.isEmpty()) {
                assertEquals(listOf(assertNotNull(b.groups.deviceGroupNostrId())), b.manager.refreshStaleLeaves(now + MarmotManager.PQ_KEY_CHANGE_REFRESH_WINDOW_SECS, random))
            }
            assertTrue(b.manager.refreshStaleLeaves(now + MarmotManager.PQ_KEY_CHANGE_REFRESH_WINDOW_SECS, random).isEmpty())
        }

    // ---- MDK #4237 --------------------------------------------------------------------------------

    @Test
    fun aFirstLinkFoundsOnlyAtTheStrongestSuite() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val pqDevice = device(keys)
            pqDevice.groups.start()
            assertEquals(pq.id, pqDevice.groups.foundingCiphersuite())
            assertNull(pqDevice.groups.linkRefusal(pq))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.UPDATE_NEW_DEVICE, pqDevice.groups.linkRefusal(MlsCiphersuite.DEFAULT))
            val classical = device(keys, postQuantum = false)
            classical.groups.start()
            assertNull(classical.groups.linkRefusal(MlsCiphersuite.DEFAULT))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.UPDATE_THIS_DEVICE, classical.groups.linkRefusal(pq))
        }

    @Test
    fun aClassicalDeviceGroupRefusesAPostQuantumSignInAndTheReverse() =
        runBlocking<Unit> {
            val (a, _) = linkedPair(postQuantum = false)
            // A turns post-quantum on later: its device group stays classical until reset.
            a.manager.supportedCiphersuites = suites
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, a.groups.linkRefusal(pq))
            assertNull(a.groups.linkRefusal(MlsCiphersuite.DEFAULT))
            val (p, _) = linkedPair()
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, p.groups.linkRefusal(MlsCiphersuite.DEFAULT))
        }

    @Test
    fun aPostQuantumDeviceGroupRequiresTheV3ProofAndAccountDevices() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            val group = a.manager.groupManager.getGroup(assertNotNull(a.groups.deviceGroupNostrId()))!!
            val required = AccountIdentityProofs.requiredBy(group.view().extensions)
            assertTrue(required.v3)
            assertFalse(required.v2)
            // A KeyPackage without a 0x8011 proof cannot be linked into it.
            val noProof = Device(KeyPair(a.signer.keyPair.privKey!!)).also { it.manager.pqIdentity = null }
            val kp = KeyPackageUtils.decodeKeyPackage(Base64.decode(noProof.manager.generateKeyPackageEvent(emptyList(), pq).content))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, a.groups.linkRefusal(pq, kp))
            assertTrue(MlDsa44.SEED_SIZE == AccountPqSeedTransfer.SEED_SIZE)
        }
}
