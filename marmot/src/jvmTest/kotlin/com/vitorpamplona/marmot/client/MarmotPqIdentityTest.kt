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

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV3
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqIdentity
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqSeedStore
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqSeedUnavailableException
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.InMemoryAccountPqSeedStore
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.InMemoryPeerPqKeyPinStore
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyPins
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyUnconfirmedException
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The account's post-quantum identity end to end (`account-identity-proof-v3.md`): `0x8011` on
 * KeyPackages and leaves, new-group selection, enabling it in an existing group, anti-downgrade,
 * the lost-seed path, the fail-closed seed store, and peer key pinning.
 */
class MarmotPqIdentityTest {
    private val groupA = "a".repeat(64)
    private val groupB = "b".repeat(64)

    private class Device(
        pq: Boolean = true,
        seeds: AccountPqSeedStore = InMemoryAccountPqSeedStore(),
        keyPair: KeyPair = KeyPair(),
    ) {
        val signer = NostrSignerInternal(keyPair)
        val published = mutableListOf<Event>()
        private val stateStore = SnapshotStateStore()
        private val messageStore = SnapshotMessageStore()
        private val bundleStore = SnapshotBundleStore()
        private val pinStore = InMemoryPeerPqKeyPinStore()
        val heldWelcomes = InMemoryMarmotHeldWelcomeStore()
        val manager = newManager()
        val identity = if (pq) AccountPqIdentity(seeds, signer.pubKey) else null
        val pins = PeerPqKeyPins(pinStore, signer.pubKey)
        val pubKey: HexKey get() = signer.pubKey

        fun lastCommit(): Event? = published.lastOrNull { it.kind == GroupEvent.KIND }

        private fun newManager() =
            MarmotManager(
                signer,
                stateStore,
                messageStore,
                bundleStore,
                publisher = { event, _ ->
                    published += event
                    true
                },
            )

        /** The same account's manager after an app restart: a new instance over the same stores. */
        suspend fun restarted(seeds: AccountPqSeedStore): Pair<MarmotManager, PeerPqKeyPins> {
            val restartedPins = PeerPqKeyPins(pinStore, signer.pubKey).also { it.restore() }
            val m = newManager()
            m.pqIdentity = AccountPqIdentity(seeds, signer.pubKey)
            m.peerPqKeyPins = restartedPins
            m.heldWelcomeStore = heldWelcomes
            m.restoreAll()
            return m to restartedPins
        }

        init {
            manager.pqIdentity = identity
            manager.peerPqKeyPins = pins
            manager.heldWelcomeStore = heldWelcomes
        }
    }

    private suspend fun found(
        creator: Device,
        groupId: HexKey,
        invitees: List<Device>,
    ) {
        creator.manager.createCurrentProfileGroup(groupId, listOf("wss://relay.invalid"), GroupProfileV1("pq", ""))
        if (invitees.isEmpty()) return
        val keyPackages = invitees.map { it.manager.generateKeyPackageEvent(relays = emptyList()) }
        val (_, welcomes) = creator.manager.addMembers(groupId, keyPackages, emptyList())
        invitees.zip(welcomes).forEach { (device, welcome) ->
            assertIs<MarmotIngestResult.JoinedGroup>(device.manager.ingest(welcome.giftWrapEvent))
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun leafComponents(kp: KeyPackageEvent): Set<Int> {
        val leaf = KeyPackageUtils.decodeKeyPackage(Base64.decode(kp.content)).leafNode
        return AppDataDictionary
            .fromExtensionsOrEmpty(leaf.extensions)
            .let { ComponentsList.supportedOrRequired(it) }
            .toSet()
    }

    @Test
    fun keyPackagesCarryAndAdvertise0x8011OnlyWithAnIdentity() =
        runBlocking<Unit> {
            val alice = Device()
            val kp = alice.manager.generateKeyPackageEvent(relays = emptyList())
            assertTrue(kp.tags.any { it.firstOrNull() == "app_components" && "0x8011" in it && "0x8009" in it })
            assertTrue(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in leafComponents(kp))
            assertTrue(KeyPackageUtils.isCryptographicallyValid(kp))

            val bob = Device(pq = false)
            val classic = bob.manager.generateKeyPackageEvent(relays = emptyList())
            assertFalse(classic.tags.any { it.firstOrNull() == "app_components" && "0x8011" in it })
            assertFalse(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in leafComponents(classic))
        }

    @Test
    fun aGroupWhoseFoundersAllCarry0x8011RequiresOnly0x8011() =
        runBlocking<Unit> {
            val alice = Device()
            val bob = Device()
            alice.manager.newGroupPqSelection = MarmotManager.NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY
            found(alice, groupA, listOf(bob))
            assertEquals(AccountIdentityProofs.ProofSet.V3_ONLY, alice.manager.pqGroupStatus(groupA)!!.required)
            assertEquals(AccountIdentityProofs.ProofSet.V3_ONLY, bob.manager.pqGroupStatus(groupA)!!.required)
            assertTrue(bob.manager.groupState(groupA)!!.requiresAccountIdentityProofV3)
            // Messages still flow.
            val msg = alice.manager.buildTextMessage(groupA, "hello")
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(msg.outbound.signedEvent))
            // Push v1 is off in a 0x8011 group.
            assertTrue(MarmotPushCoordinator(bob.manager).forbidsV1(groupA))
        }

    @Test
    fun aFounderWithout0x8011KeepsTheGroupOn0x8009AndAnAdminEnablesItLater() =
        runBlocking<Unit> {
            val alice = Device()
            val bob = Device()
            val carol = Device(pq = false)
            found(alice, groupA, listOf(bob, carol))
            assertEquals(AccountIdentityProofs.ProofSet.V2_ONLY, alice.manager.pqGroupStatus(groupA)!!.required)
            assertEquals(listOf(carol.pubKey), alice.manager.pqGroupStatus(groupA)!!.activationBlockers)
            assertNotNull(alice.manager.pqActivationBlocker(groupA))
            assertFailsWith<IllegalStateException> { alice.manager.requirePostQuantumIdentity(groupA) }

            // Carol upgrades: her leaf is refreshed with 0x8011, then the admin can enable it.
            carol.manager.pqIdentity = AccountPqIdentity(InMemoryAccountPqSeedStore(), carol.pubKey)
            // The first pass schedules the refresh inside its random window; a later pass commits it.
            assertEquals(emptyList(), carol.manager.refreshStaleLeaves(now = 1_000))
            val refreshed = carol.manager.refreshStaleLeaves(now = Long.MAX_VALUE / 2)
            assertEquals(listOf(groupA), refreshed)
            val carolCommit = assertNotNull(carol.lastCommit())
            listOf(alice, bob).forEach { assertIs<MarmotIngestResult.Commit>(it.manager.ingest(carolCommit)) }
            assertNull(alice.manager.pqActivationBlocker(groupA))

            val enable = alice.manager.requirePostQuantumIdentity(groupA, dropV2 = false)
            listOf(bob, carol).forEach { assertIs<MarmotIngestResult.Commit>(it.manager.ingest(enable.signedEvent)) }
            listOf(alice, bob, carol).forEach {
                assertEquals(AccountIdentityProofs.ProofSet.BOTH, it.manager.pqGroupStatus(groupA)!!.required)
            }
            // A non-admin cannot.
            assertNotNull(bob.manager.pqActivationBlocker(groupA))
            // Dropping 0x8009 afterwards is allowed while 0x8011 stays required.
            val drop = alice.manager.requirePostQuantumIdentity(groupA, dropV2 = true)
            listOf(bob, carol).forEach { assertIs<MarmotIngestResult.Commit>(it.manager.ingest(drop.signedEvent)) }
            assertEquals(AccountIdentityProofs.ProofSet.V3_ONLY, carol.manager.pqGroupStatus(groupA)!!.required)
        }

    @Test
    fun theDefaultFoundsAClassicalGroupOn0x8009UntilWhiteNoiseShips0x8011() =
        runBlocking<Unit> {
            // A released White Noise (MDK before 0.24) publishes no 0x8011 proof, so a classical group
            // founded alone or with 0x8011 carriers only stays on {0x8009} and can still take it later.
            assertEquals(MarmotManager.NewGroupPqSelection.KEEP_V2, MarmotManager.NewGroupPqSelection.DEFAULT)
            val alice = Device()
            val bob = Device()
            found(alice, groupA, listOf(bob))
            assertEquals(AccountIdentityProofs.ProofSet.V2_ONLY, alice.manager.pqGroupStatus(groupA)!!.required)
            assertEquals(AccountIdentityProofs.ProofSet.V2_ONLY, bob.manager.pqGroupStatus(groupA)!!.required)
            val msg = alice.manager.buildTextMessage(groupA, "hello")
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(msg.outbound.signedEvent))
        }

    @Test
    fun aCommitCannotStopRequiring0x8011() =
        runBlocking<Unit> {
            val alice = Device()
            val bob = Device()
            alice.manager.newGroupPqSelection = MarmotManager.NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY
            found(alice, groupA, listOf(bob))
            val live = alice.manager.groupManager.getGroup(groupA)!!
            val required = ComponentsList.supportedOrRequired(live.appDataDictionary()).toMutableSet()
            required.remove(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)
            required.add(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)
            live.proposeAppDataUpdate(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(required))
            val e = assertFailsWith<Exception> { live.commit() }
            assertTrue(e.message.orEmpty().contains("0x8011"), e.message)
        }

    @Test
    fun anUnanswerableSeedStoreMintsNothing() =
        runBlocking<Unit> {
            val broken =
                object : AccountPqSeedStore {
                    var saves = 0

                    override suspend fun load(account: HexKey): ByteArray? = throw IllegalStateException("keyring locked")

                    override suspend fun save(
                        account: HexKey,
                        seed: ByteArray,
                    ) {
                        saves++
                    }

                    override suspend fun delete(account: HexKey) {}
                }
            val alice = Device(seeds = broken)
            assertFailsWith<AccountPqSeedUnavailableException> { alice.manager.generateKeyPackageEvent(relays = emptyList()) }
            assertEquals(0, broken.saves)
            assertIs<AccountPqIdentity.Status.Unavailable>(alice.identity!!.status.value)
            assertFalse(alice.manager.hasActiveKeyPackages())
        }

    @Test
    fun aSeedThatDoesNotReadBackIsRemoved() =
        runBlocking<Unit> {
            val forgetful =
                object : AccountPqSeedStore {
                    var deleted = false

                    override suspend fun load(account: HexKey): ByteArray? = null

                    override suspend fun save(
                        account: HexKey,
                        seed: ByteArray,
                    ) {}

                    override suspend fun delete(account: HexKey) {
                        deleted = true
                    }
                }
            val identity = AccountPqIdentity(forgetful, "c".repeat(64))
            assertFailsWith<AccountPqSeedUnavailableException> { identity.keyPair() }
            assertTrue(forgetful.deleted)
        }

    @Test
    fun theSeedIsGeneratedOnceAndReplacedOnRequest() =
        runBlocking<Unit> {
            val store = InMemoryAccountPqSeedStore()
            val first = AccountPqIdentity(store, "d".repeat(64)).keyPair()
            val again = AccountPqIdentity(store, "d".repeat(64)).keyPair()
            assertEquals(first.publicKey.toHexKey(), again.publicKey.toHexKey())
            val identity = AccountPqIdentity(store, "d".repeat(64))
            val replaced = identity.replaceSeed(ByteArray(MlDsa44.SEED_SIZE) { 7 })
            assertEquals(MlDsa44.keyPairFromSeed(ByteArray(32) { 7 }).publicKey.toHexKey(), replaced.publicKey.toHexKey())
            assertEquals(replaced.publicKey.toHexKey(), AccountPqIdentity(store, "d".repeat(64)).keyPair().publicKey.toHexKey())
        }

    @Test
    fun aLostSeedRefreshesLeavesAndPeersSeeTheKeyChange() =
        runBlocking<Unit> {
            val aliceSeeds = InMemoryAccountPqSeedStore()
            val alice = Device(seeds = aliceSeeds)
            val bob = Device()
            found(alice, groupA, listOf(bob))
            val before = bob.pins.pinFor(alice.pubKey)
            assertNotNull(before, "bob pins alice's key at the join")

            // Alice's seed is lost: a fresh one is generated and her leaf refreshed within MDK's
            // self-update jitter (here none, so at once).
            aliceSeeds.delete(alice.pubKey)
            alice.manager.pqIdentity = AccountPqIdentity(aliceSeeds, alice.pubKey)
            alice.manager.pqKeyChangeRefreshWindowSecs = 0
            assertEquals(listOf(groupA), alice.manager.refreshStaleLeaves())
            val commit = assertNotNull(alice.lastCommit())
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(commit))

            val alerts = bob.pins.alertsFor(groupA)
            assertEquals(1, alerts.size)
            assertEquals(PeerPqKeyPins.AlertKind.KEY_CHANGED, alerts[0].kind)
            assertEquals(alice.pubKey, alerts[0].account)
            assertEquals(before.pqPubKeyHash, alerts[0].pinnedHash)
            // The pin stays until bob confirms; then the alert goes.
            assertEquals(before.pqPubKeyHash, bob.pins.pinFor(alice.pubKey)!!.pqPubKeyHash)
            bob.manager.confirmPeerPqKey(alice.pubKey, alerts[0].observedHash)
            assertTrue(bob.pins.alertsFor(groupA).isEmpty())
            assertEquals(alerts[0].observedHash, bob.pins.pinFor(alice.pubKey)!!.pqPubKeyHash)
        }

    @Test
    fun aKeyChangeOnTheBranchConvergenceChoosesRaisesTheAlert() =
        runBlocking<Unit> {
            // The lower account wins the committer tie-break between two Commits on one parent.
            val (lower, higher) = KeyPair().let { a -> KeyPair().let { b -> if (a.pubKey.toHexKey() < b.pubKey.toHexKey()) a to b else b to a } }
            val carolSeeds = InMemoryAccountPqSeedStore()
            val alice = Device()
            val bob = Device(keyPair = higher)
            val carol = Device(seeds = carolSeeds, keyPair = lower)
            found(alice, groupA, listOf(bob))
            val carolKp = carol.manager.generateKeyPackageEvent(relays = emptyList())
            val (add, welcomes) = alice.manager.addMembers(groupA, listOf(carolKp), emptyList())
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(assertNotNull(add).signedEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(welcomes.single().giftWrapEvent))
            val pinned = assertNotNull(alice.pins.pinFor(carol.pubKey)).pqPubKeyHash

            // Carol's seed is lost and her leaf refreshed while Bob commits on the same parent.
            carolSeeds.delete(carol.pubKey)
            carol.manager.pqIdentity = AccountPqIdentity(carolSeeds, carol.pubKey)
            carol.manager.pqKeyChangeRefreshWindowSecs = 0
            assertEquals(listOf(groupA), carol.manager.refreshStaleLeaves())
            val fromCarol = assertNotNull(carol.lastCommit())
            val fromBob = bob.manager.selfUpdate(groupA).signedEvent

            // Alice applies Bob's first; Carol's opens a pass, and Carol's branch wins it.
            assertIs<MarmotIngestResult.Commit>(alice.manager.ingest(fromBob))
            alice.manager.ingest(fromCarol)
            alice.manager.driveConvergenceToSettlement(pollMs = 20)

            val carolLeaf =
                alice.manager
                    .pqGroupStatus(groupA)!!
                    .members
                    .single { it.account == carol.pubKey }
            assertTrue(carolLeaf.pqPubKeyHash != pinned, "Alice is on Carol's branch, with Carol's new key")
            val alert = alice.pins.alertsFor(groupA).single()
            assertEquals(PeerPqKeyPins.AlertKind.KEY_CHANGED, alert.kind)
            assertEquals(carol.pubKey, alert.account)
            assertEquals(carolLeaf.pqPubKeyHash, alert.observedHash)
        }

    @Test
    fun aKeyPackageWithAnotherKeyIsHeldUntilConfirmed() =
        runBlocking<Unit> {
            val alice = Device()
            val bobSeeds = InMemoryAccountPqSeedStore()
            val bob = Device(seeds = bobSeeds)
            found(alice, groupA, listOf(bob))
            // Bob loses his seed and publishes a KeyPackage under the new key.
            bobSeeds.delete(bob.pubKey)
            bob.manager.pqIdentity = AccountPqIdentity(bobSeeds, bob.pubKey)
            val kp = bob.manager.generateKeyPackageEvent(relays = emptyList())

            alice.manager.createCurrentProfileGroup(groupB, listOf("wss://relay.invalid"), GroupProfileV1("second", ""))
            val refused = assertFailsWith<PeerPqKeyUnconfirmedException> { alice.manager.addMembers(groupB, listOf(kp), emptyList()) }
            assertTrue(refused.message!!.startsWith("peer_pq_key_unconfirmed"))
            assertEquals(
                PeerPqKeyPins.AlertSource.KEY_PACKAGE,
                alice.pins.alerts.value
                    .single()
                    .source,
            )
            alice.manager.confirmPeerPqKey(bob.pubKey, refused.alerts.single().observedHash)
            val (_, welcomes) = alice.manager.addMembers(groupB, listOf(kp), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.single().giftWrapEvent))
        }

    @Test
    fun aWelcomeShowingAnotherKeyIsHeldUntilConfirmed() =
        runBlocking<Unit> {
            val aliceSeeds = InMemoryAccountPqSeedStore()
            val alice = Device(seeds = aliceSeeds)
            val bob = Device()
            found(alice, groupA, listOf(bob))
            // Alice loses her seed, then invites bob into a new group.
            aliceSeeds.delete(alice.pubKey)
            alice.manager.pqIdentity = AccountPqIdentity(aliceSeeds, alice.pubKey)
            alice.manager.createCurrentProfileGroup(groupB, listOf("wss://relay.invalid"), GroupProfileV1("second", ""))
            val (_, welcomes) = alice.manager.addMembers(groupB, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            val held = assertIs<MarmotIngestResult.HeldWelcome>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertEquals(listOf(alice.pubKey), held.accounts)
            assertFalse(bob.manager.isMember(groupB))
            assertEquals(setOf(groupB), bob.manager.heldWelcomeGroups())

            val alert =
                bob.pins.alerts.value
                    .single { it.source == PeerPqKeyPins.AlertSource.WELCOME }
            val retried = bob.manager.confirmPeerPqKey(alice.pubKey, alert.observedHash)
            assertIs<MarmotIngestResult.JoinedGroup>(retried[groupB])
            assertTrue(bob.manager.isMember(groupB))
        }

    @Test
    fun aHeldWelcomeOutlivesARestart() =
        runBlocking<Unit> {
            val aliceSeeds = InMemoryAccountPqSeedStore()
            val alice = Device(seeds = aliceSeeds)
            val bobSeeds = InMemoryAccountPqSeedStore()
            val bob = Device(seeds = bobSeeds)
            found(alice, groupA, listOf(bob))
            aliceSeeds.delete(alice.pubKey)
            alice.manager.pqIdentity = AccountPqIdentity(aliceSeeds, alice.pubKey)
            alice.manager.createCurrentProfileGroup(groupB, listOf("wss://relay.invalid"), GroupProfileV1("second", ""))
            val (_, welcomes) = alice.manager.addMembers(groupB, listOf(bob.manager.generateKeyPackageEvent(relays = emptyList())), emptyList())
            assertIs<MarmotIngestResult.HeldWelcome>(bob.manager.ingest(welcomes.single().giftWrapEvent))
            assertEquals(setOf(groupB), decodeHeldWelcomes(bob.heldWelcomes.load()).keys)

            // The app restarts, and the relays never send the wrap again (its `since` moved on).
            val (restarted, restartedPins) = bob.restarted(bobSeeds)
            assertEquals(setOf(groupB), restarted.heldWelcomeGroups())
            assertEquals(setOf(groupB), restarted.heldWelcomeGroupIds.value)
            val alert = restartedPins.alerts.value.single { it.source == PeerPqKeyPins.AlertSource.WELCOME }
            val retried = restarted.confirmPeerPqKey(alice.pubKey, alert.observedHash)
            assertIs<MarmotIngestResult.JoinedGroup>(retried[groupB])
            assertTrue(restarted.isMember(groupB))
            assertEquals(emptySet(), restarted.heldWelcomeGroups())
            assertTrue(decodeHeldWelcomes(bob.heldWelcomes.load()).isEmpty())
        }

    @Test
    fun heldWelcomesRoundTripAndSkipJunk() {
        val rumors = mapOf(groupA to "{\"kind\":444,\"content\":\"a\\tb\"}", groupB to "{}")
        assertEquals(rumors, decodeHeldWelcomes(encodeHeldWelcomes(rumors)))
        assertTrue(decodeHeldWelcomes("other-format\nH\tx\ty".encodeToByteArray()).isEmpty())
        assertEquals(mapOf(groupA to "{}"), decodeHeldWelcomes("marmot-held-welcomes-v1\nH\t$groupA\t{}\nbroken\n".encodeToByteArray()))
    }

    @Test
    fun aDowngradedLeafRaisesAnAlert() =
        runBlocking<Unit> {
            val alice = Device()
            val bob = Device()
            val carol = Device()
            alice.manager.newGroupPqSelection = MarmotManager.NewGroupPqSelection.KEEP_V2
            found(alice, groupA, listOf(bob, carol))
            assertEquals(AccountIdentityProofs.ProofSet.V2_ONLY, carol.manager.pqGroupStatus(groupA)!!.required)
            // Bob's leaf drops 0x8011 (an old release, or an attacker holding his MLS key): the
            // Commit applies in a {0x8009} group, and carol is alerted.
            // Build a leaf without 0x8011 directly on a clone of the state.
            val group = bob.manager.groupManager.getGroup(groupA)!!
            val mine = group.members().first { it.first == group.leafIndex }.second
            val dict =
                AppDataDictionary
                    .fromExtensionsOrEmpty(mine.extensions)
            val withoutV3 =
                AppDataDictionary(dict.entries.filterNot { it.componentId == AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 })
                    .let { d ->
                        d.with(
                            ComponentsList.APP_COMPONENTS_ID,
                            ComponentsList.encode(ComponentsList.supportedOrRequired(d).filterNot { it == AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 }),
                        )
                    }
            group.advertiseInNextCommit(
                MarmotCapabilities
                    .currentProfileLeaf(),
                mine.extensions.filterNot { it.extensionType == AppDataDictionary.EXTENSION_TYPE } + withoutV3.toExtension(),
            )
            val result = group.commit()
            val event = bob.manager.outboundProcessor.buildCommitEvent(groupA, result.framedCommitBytes, result.preCommitExporterSecret)
            assertIs<MarmotIngestResult.Commit>(carol.manager.ingest(event.signedEvent))
            val alert = carol.pins.alertsFor(groupA).single()
            assertEquals(PeerPqKeyPins.AlertKind.DOWNGRADE, alert.kind)
            assertEquals(bob.pubKey, alert.account)
        }

    @Test
    fun theProofValidatesInsideALeafAndTheFixtureHashIsItsFingerprint() =
        runBlocking<Unit> {
            val alice = Device()
            val kp = alice.manager.generateKeyPackageEvent(relays = emptyList())

            @OptIn(ExperimentalEncodingApi::class)
            val leaf = KeyPackageUtils.decodeKeyPackage(Base64.decode(kp.content)).leafNode
            val key = assertNotNull(AccountIdentityProofs.verifiedPqPubKey(leaf, com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite.DEFAULT))
            assertEquals(
                alice.identity!!
                    .keyPair()
                    .publicKey
                    .toHexKey(),
                key.toHexKey(),
            )
            val status = assertIs<AccountPqIdentity.Status.Active>(alice.identity.status.value)
            assertEquals(AccountIdentityProofV3.pqPubKeyHash(key).toHexKey(), status.pqPubKeyHash)
        }
}
