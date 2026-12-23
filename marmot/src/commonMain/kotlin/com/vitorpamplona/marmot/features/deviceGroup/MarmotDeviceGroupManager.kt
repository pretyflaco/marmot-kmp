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

import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.WelcomeDelivery
import com.vitorpamplona.marmot.WelcomeResult
import com.vitorpamplona.marmot.appComponents.AccountDevicesV1
import com.vitorpamplona.marmot.appComponents.AdminPolicyV1
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceRosterRules
import com.vitorpamplona.marmot.appComponents.DeviceRosterUpdateV1
import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.marmot.appComponents.DeviceStatusV1
import com.vitorpamplona.marmot.appComponents.DeviceTagV1
import com.vitorpamplona.marmot.appComponents.EncryptedMediaV2
import com.vitorpamplona.marmot.appComponents.GroupLifecycleV1
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.MarmotGroupState
import com.vitorpamplona.marmot.appComponents.NostrRoutingV1
import com.vitorpamplona.marmot.appComponents.RejectedSlotV1
import com.vitorpamplona.marmot.appComponents.RejectionReasonV1
import com.vitorpamplona.marmot.appComponents.RosterOperationV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV2
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV3
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqSeedUnavailableException
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.features.accountSync.AccountSyncState
import com.vitorpamplona.marmot.features.accountSync.AccountSyncStore
import com.vitorpamplona.marmot.features.accountSync.HistoryAttachmentKey
import com.vitorpamplona.marmot.features.accountSync.HistoryBundles
import com.vitorpamplona.marmot.features.accountSync.HistoryDelivery
import com.vitorpamplona.marmot.features.accountSync.HistoryEvent
import com.vitorpamplona.marmot.features.accountSync.HistoryKeys
import com.vitorpamplona.marmot.features.accountSync.InMemoryAccountSyncStore
import com.vitorpamplona.marmot.features.accountSync.InvitationGeneration
import com.vitorpamplona.marmot.features.accountSync.SmallStateItem
import com.vitorpamplona.marmot.features.accountSync.SmallStateMessages
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.groups.MlsGroupManager
import com.vitorpamplona.marmot.groups.currentNostrGroupId
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.KeyPackageBundleCodec
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNodeSource
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * An account's device group (`features/device-group.md`): linking, the roster, private KeyPackages,
 * sibling Welcomes, gap filling, heartbeats, removal, sign-out and sign-ins.
 *
 * Built by `MarmotManager` when its `deviceGroupConfig` is set; that config is the one switch an app
 * flips. Every Commit here is staged ([MlsGroupManager.StagedCommit]): the caller publishes it, then
 * [applyStaged] (publish-before-apply). App events for siblings go out as [OutboundGroupEvent]s in the
 * device group: returned by the call that makes them, or, for answers to inbound traffic, queued in
 * the durable device-group outbox ([peekOutbox] / [ackOutbox], or legacy [drainOutbox]).
 */
class MarmotDeviceGroupManager internal constructor(
    private val signer: NostrSigner,
    private val groupManager: MlsGroupManager,
    private val trustStore: DeviceGroupTrustStore,
    private val keyPackageStore: PrivateKeyPackageStore,
    private var slot: HexKey?,
    private val relays: List<String>,
    private val manager: MarmotManager?,
    private val syncStore: AccountSyncStore = InMemoryAccountSyncStore(),
    private val relayProvider: (suspend () -> List<String>)? = null,
    private val client: String = "",
    private val platform: String = "",
    private val workStore: DeviceGroupWorkStore = InMemoryDeviceGroupWorkStore(),
    private val outboxStore: DeviceGroupOutboxStore = InMemoryDeviceGroupOutboxStore(),
) {
    /**
     * Optional notification invoked synchronously, strictly outside [lock], whenever new events are
     * durably appended to the device-group outbox or [start] loads pre-existing unacknowledged
     * entries. Initialized from [MarmotDeviceGroupConfig.onOutboxUpdated] and may also be set
     * directly on the manager. Non-cancellation exceptions are caught and logged.
     */
    @Volatile
    var onOutboxUpdated: (() -> Unit)? = null

    /** The device group of [manager], as its config sets it up. Call [start] before use. */
    constructor(manager: MarmotManager, config: MarmotDeviceGroupConfig) :
        this(
            manager.signer,
            manager.groupManager,
            config.trustStore,
            config.privateKeyPackageStore,
            null,
            config.relays,
            manager,
            config.accountSyncStore,
            config.relayProvider,
            config.client,
            config.platform,
            config.workStore,
            config.outboxStore,
        ) {
        this.onOutboxUpdated = config.onOutboxUpdated
    }

    /** Linking only, over a bare [MlsGroupManager], with this device's slot given. */
    constructor(
        signer: NostrSigner,
        groupManager: MlsGroupManager,
        trustStore: DeviceGroupTrustStore,
        ownSlot: HexKey,
        relays: List<String>,
    ) : this(signer, groupManager, trustStore, InMemoryPrivateKeyPackageStore(), ownSlot, relays, null)

    private val ownSlot: HexKey get() = checkNotNull(slot) { "call start() first" }

    @Volatile
    private var cached: DeviceGroupTrust? = null

    @Volatile
    private var outbox: List<OutboundGroupEvent> = emptyList()

    @Volatile
    private var outboxLoaded = false
    private val outboxLoadLock = Mutex()

    /**
     * One device-group operation at a time. [refresh] runs after every kind:445 of every group,
     * and ingest is serialized only per group, so it raced [onAppEvent] and the `stage*` calls of
     * the front end's tick: a read-modify-write of the trust record lost one side's change, and the
     * work lists ([edits], [owedHistories], …) are plain lists. Never held across a publish:
     * [applyStaged] takes it only for its [refresh].
     */
    private val lock = Mutex()
    private var outboxDirtyForCallback = false

    private suspend inline fun <T> withOutboxNotifyLock(block: () -> T): T {
        var shouldNotify = false
        var primary: Throwable? = null
        try {
            return lock.withLock {
                try {
                    block()
                } finally {
                    if (outboxDirtyForCallback) {
                        outboxDirtyForCallback = false
                        shouldNotify = true
                    }
                }
            }
        } catch (t: Throwable) {
            primary = t
            throw t
        } finally {
            if (shouldNotify) {
                try {
                    notifyOutboxUpdated()
                } catch (e: CancellationException) {
                    if (primary != null) primary.addSuppressed(e) else throw e
                }
            }
        }
    }

    private fun notifyOutboxUpdated() {
        val callback = onOutboxUpdated ?: return
        try {
            callback()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w(TAG, "onOutboxUpdated callback failed", e)
        }
    }

    /**
     * The device-group state [refresh] last brought everything up to date for (group, epoch,
     * epoch authenticator). The per-leaf claims (an AEAD open and an Ed25519 check per leaf) and
     * the KeyPackage store read depend only on it, so a refresh for another group's event, which is
     * almost every one, skips them.
     */
    private var refreshedAt: String? = null

    /** Live gap-fill claims: (chat, target slot) to claimant slot to expiry. */
    private val claims = HashMap<Pair<HexKey, HexKey>, MutableMap<HexKey, Long>>()

    /** Post-link inventory pages this new device received: revision, total and the tokens. */
    private var inventory: Triple<Long, Long, MutableSet<HexKey>>? = null

    /** The `closed` count of the current [inventory] revision (marmot#527). */
    private var inventoryClosed: Long = 0

    /** The `expires_at` of the current [inventory] revision, which its every page carries. */
    private var inventoryExpiresAt: Long = 0

    /**
     * Loads the trust record, resolves this device's slot (its primary KeyPackage `d`), and makes the
     * KeyPackages it mints carry its device tag.
     */
    suspend fun start() {
        withOutboxNotifyLock {
            startLocked()
        }
    }

    private suspend fun startLocked() {
        val m = manager
        if (slot == null && m != null) slot = m.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)
        cached = trustStore.load() ?: DeviceGroupTrust(ownSlot)
        m?.keyPackageRotationManager?.leafComponents = { key -> ownTagComponents(key) }
        loadWork()
        loadOutbox()
        if (outbox.isNotEmpty()) outboxDirtyForCallback = true
        reconcilePendingDeclines()
        reconcilePendingOutboxWork(TimeUtils.now())
    }

    suspend fun trust(): DeviceGroupTrust = cached ?: (trustStore.load() ?: DeviceGroupTrust(ownSlot)).also { cached = it }

    private suspend fun saveTrust(trust: DeviceGroupTrust) {
        trustStore.save(trust)
        cached = trust
    }

    private suspend fun keyPackages(): PrivateKeyPackages = keyPackageStore.load() ?: PrivateKeyPackages()

    /** Whether [nostrGroupId] is this device's trusted device group, which no chat list shows. */
    fun isTrustedDeviceGroup(nostrGroupId: HexKey): Boolean = cached?.let { !it.unlinked && it.trustedNostrGroupId == nostrGroupId } == true

    suspend fun deviceGroupNostrId(): HexKey? = trust().trustedNostrGroupId

    /**
     * Whether [nostrGroupId] is a device group, which no chat list, count or notification shows
     * (`device-group.md` "Keeping it out of sight"): the trusted one, the destination of a move not
     * made yet, the one a move left, or any group whose state carries a device roster (`0x800e`).
     */
    fun isOwnDeviceGroup(nostrGroupId: HexKey): Boolean {
        val t = cached
        if (t != null && (t.trustedNostrGroupId == nostrGroupId || t.move?.nostrGroupId == nostrGroupId || t.movedFrom?.nostrGroupId == nostrGroupId)) return true
        val group = groupManager.getGroup(nostrGroupId) ?: return false
        return DeviceRosterRules.rosterOf(group.view().extensions) != null
    }

    suspend fun isDeviceGroup(nostrGroupId: HexKey): Boolean = trust().trustedNostrGroupId == nostrGroupId

    private fun deviceGroup(): MlsGroup? = cached?.trustedNostrGroupId?.let { groupManager.getGroup(it) }

    /**
     * The ciphersuite whose signature scheme this account's device tags are under: the trusted device
     * group's (`device-tag-v1.md`), `0x0001` before there is one.
     */
    private fun tagSuite(): MlsCipherSuite = deviceGroup()?.cipherSuite ?: MlsCipherSuite.DEFAULT

    /** The public `tag_signature_key` of a tag signing [seed] under [suite]. `0x0001` is Ed25519, as it always was. */
    private fun tagPublicKey(
        seed: ByteArray,
        suite: MlsCipherSuite,
    ): ByteArray = if (suite.id == MlsCipherSuite.DEFAULT.id) Ed25519.keyPairFromSeed(seed).publicKey else suite.signatureKeyPair(seed).publicKey

    suspend fun roster(): DeviceRosterV1? = trust().trustedNostrGroupId?.let { groupManager.getGroup(it) }?.let { DeviceRosterRules.rosterOf(it.view().extensions) }

    private suspend fun loadOutbox() {
        if (outboxLoaded) return
        outboxLoadLock.withLock {
            if (outboxLoaded) return
            val persisted = outboxStore.load()
            if (persisted != null) {
                val merged = outbox.toMutableList()
                persisted.events.forEach { entry ->
                    if (merged.none { it.signedEvent.id == entry.signedEvent.id }) {
                        merged.add(entry)
                    }
                }
                check(merged.size <= DeviceGroupOutbox.MAX_EVENTS) {
                    "Device-group outbox capacity exceeded on load (max=${DeviceGroupOutbox.MAX_EVENTS})"
                }
                outbox = merged
            }
            outboxLoaded = true
        }
    }

    private suspend fun requireOutboxCapacity(needed: Int) {
        check(hasOutboxCapacity(needed)) {
            "Device-group outbox capacity exceeded (max=${DeviceGroupOutbox.MAX_EVENTS})"
        }
    }

    private suspend fun hasOutboxCapacity(needed: Int): Boolean {
        if (needed <= 0) return true
        loadOutbox()
        return outbox.size + needed <= DeviceGroupOutbox.MAX_EVENTS
    }

    private suspend fun enqueueOutbox(events: List<OutboundGroupEvent>) {
        if (events.isEmpty()) return
        loadOutbox()
        val updated = outbox.toMutableList()
        var added = false
        for (event in events) {
            if (updated.none { it.signedEvent.id == event.signedEvent.id }) {
                updated.add(event)
                added = true
            }
        }
        if (!added) return
        check(updated.size <= DeviceGroupOutbox.MAX_EVENTS) {
            "Device-group outbox capacity exceeded (max=${DeviceGroupOutbox.MAX_EVENTS})"
        }
        outboxStore.save(DeviceGroupOutbox(updated))
        outbox = updated
        outboxDirtyForCallback = true
    }

    /**
     * Pending answers and proposals queued for the device group (`marmot-kmp#32`), in FIFO order,
     * without removing them. Callers using a durable [DeviceGroupOutboxStore] should persist or
     * publish these events and remove only acknowledged ids via [ackOutbox].
     *
     * The outbox holds at most [DeviceGroupOutbox.MAX_EVENTS] events. While it is full, inbound
     * private KeyPackage requests, broadcast requests, rewound device-group small-state
     * re-broadcasts, and moves ready to complete wait quietly without throwing out of
     * `MarmotManager.ingest` or convergence settlement. The answers and re-broadcasts are durably
     * persisted in [DeviceGroupWork] and queued as soon as [ackOutbox] frees room (or on the next
     * [refresh] / [start]). A move is made by the first [refresh] that finds room, and the deferred
     * work leaves the room to it meanwhile. Hosts should acknowledge promptly.
     */
    suspend fun peekOutbox(): List<OutboundGroupEvent> =
        lock.withLock {
            loadOutbox()
            outbox
        }

    /**
     * Removes pending outbox entries whose `signedEvent.id` is in [eventIds], persists the
     * updated outbox to [DeviceGroupOutboxStore], and reconciles any deferred outbox work that
     * was waiting for room.
     *
     * That work may put new events in the outbox, so a host reads [peekOutbox] again after
     * acknowledging, until it is empty; [onOutboxUpdated] is called when it did.
     */
    suspend fun ackOutbox(eventIds: Collection<HexKey>) {
        if (eventIds.isEmpty()) return
        withOutboxNotifyLock {
            loadOutbox()
            val acked = eventIds.toSet()
            val remaining = outbox.filterNot { it.signedEvent.id in acked }
            if (remaining.size == outbox.size) return@withOutboxNotifyLock
            outboxStore.save(DeviceGroupOutbox(remaining))
            outbox = remaining
            reconcilePendingOutboxWork(TimeUtils.now())
        }
    }

    /**
     * Legacy synchronous drain that returns queued events and clears only the in-memory list.
     *
     * Because it is non-suspending, it cannot update a persistent [DeviceGroupOutboxStore]: drained
     * events would remain in storage and reload on restart. Do not combine with a durable store;
     * prefer [peekOutbox] + [ackOutbox].
     */
    @Deprecated(
        "Use peekOutbox() + ackOutbox() when using a persistent DeviceGroupOutboxStore; drainOutbox() clears only in-memory state.",
        ReplaceWith("peekOutbox()"),
    )
    fun drainOutbox(): List<OutboundGroupEvent> = outbox.also { outbox = emptyList() }

    // =================================================================================================
    // Tags (device-tag-v1.md "Producing tags")
    // =================================================================================================

    /**
     * The `0x800f` entry for a new leaf with [signatureKey], once this device can tag: it trusts a
     * device group whose roster lists it with its `tag_signature_key`, and its own first Commit there
     * has tagged its leaf (`device-tag-v1.md` "Producing tags", marmot#521). Empty before that.
     */
    fun ownTagComponents(signatureKey: ByteArray): List<ComponentData> {
        val t = cached ?: return emptyList()
        val seed = t.tagSigningSeed ?: return emptyList()
        val view = deviceGroup()?.view() ?: return emptyList()
        val roster = DeviceRosterRules.rosterOf(view.extensions) ?: return emptyList()
        val tagKey = roster.device(t.ownSlot)?.tagSignatureKey ?: return emptyList()
        if (tagKey != tagPublicKey(seed.hexToByteArray(), tagSuite()).toHexKey()) return emptyList()
        val ownLeaf = view.leafNode(view.myLeafIndex) ?: return emptyList()
        if (DeviceTagV1.read(ownLeaf, roster, tagSuite()) != DeviceTagV1.Claim.Device(t.ownSlot)) return emptyList()
        val tag = DeviceTagV1.produce(roster.leafTagKey.hexToByteArray(), t.ownSlot.hexToByteArray(), signatureKey, seed.hexToByteArray(), suite = tagSuite())
        return listOf(ComponentData(DeviceTagV1.COMPONENT_ID, tag.encode()))
    }

    /** Who holds each of this account's leaves in [nostrGroupId], as this device reads their tags. */
    suspend fun claims(nostrGroupId: HexKey): List<DeviceTagV1.Claim> = leafClaims(nostrGroupId).map { it.second }

    private suspend fun leafClaims(nostrGroupId: HexKey): List<Pair<Int, DeviceTagV1.Claim>> {
        val roster = roster() ?: return emptyList()
        val view = groupManager.getGroup(nostrGroupId)?.view() ?: return emptyList()
        return (0 until view.leafCount).mapNotNull { i ->
            val leaf = view.leafNode(i) ?: return@mapNotNull null
            if (view.memberIdentityHex(i) != signer.pubKey) null else i to DeviceTagV1.read(leaf, roster, tagSuite())
        }
    }

    /**
     * The slots whose link is made (`device-group.md` "Approving", marmot#521): a leaf of the device
     * group carries a tag that reads as the slot, which only the device's own first Commit, or its
     * founding, puts there. A key in an entry says nothing about it: the Add that links a device
     * sets it.
     */
    private fun madeSlots(
        view: GroupView,
        roster: DeviceRosterV1,
        suite: MlsCipherSuite = tagSuite(),
    ): Set<HexKey> =
        (0 until view.leafCount).mapNotNullTo(HashSet()) { i ->
            view.leafNode(i)?.let { (DeviceTagV1.read(it, roster, suite) as? DeviceTagV1.Claim.Device)?.slot }
        }

    /**
     * The ciphersuites each made device's leaf in the trusted device group lists in
     * `capabilities.ciphersuites`, by slot (`features/device-group.md`, "Private KeyPackages": the
     * suites a sibling's stock is tracked for).
     */
    private suspend fun leafCiphersuites(): Map<HexKey, List<Int>> {
        val roster = roster() ?: return emptyMap()
        val view = deviceGroup()?.view() ?: return emptyMap()
        val out = HashMap<HexKey, List<Int>>()
        for (i in 0 until view.leafCount) {
            val leaf = view.leafNode(i) ?: continue
            val slot = (DeviceTagV1.read(leaf, roster, tagSuite()) as? DeviceTagV1.Claim.Device)?.slot ?: continue
            out[slot] = leaf.capabilities.ciphersuites
        }
        return out
    }

    /**
     * The ciphersuites a chat this device creates may run on: each of [supportedCiphersuites] that every
     * `active` or `inactive` sibling leaf in the trusted device group lists ("Creating chats"), so an
     * un-upgraded sibling is never stranded. `0x0001` always.
     */
    suspend fun chatCiphersuites(): List<Int> {
        val listed = leafCiphersuites()
        val siblings = eligibleSiblings(requireAddToAll = false).map { listed[it.slot].orEmpty() }
        return supportedCiphersuites().filter { cs -> cs == MlsCiphersuite.DEFAULT.id || siblings.all { cs in it } }
    }

    /** The ciphersuite of a private KeyPackage this device issued, from its bundle. */
    private fun PrivateKeyPackages.Issued.ciphersuite(): Int = runCatching { KeyPackageBundleCodec.decode(bundle).keyPackage.cipherSuite }.getOrDefault(MlsCiphersuite.DEFAULT.id)

    /**
     * Whether this issued private KeyPackage's leaf carries [key] in its `0x8011` (always, without a
     * post-quantum identity): one under an earlier key, before a seed transfer or a lost seed, is stale.
     */
    private fun PrivateKeyPackages.Issued.carriesKey(key: ByteArray?): Boolean {
        if (key == null) return true
        // This device's own bundle: the key is read, not verified again.
        return runCatching {
            val leaf = KeyPackageBundleCodec.decode(bundle).keyPackage.leafNode
            AccountIdentityProofV3.pqPubKeyOf(AppDataDictionary.fromExtensions(leaf.extensions)?.get(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3))?.contentEquals(key) == true
        }.getOrDefault(true)
    }

    /** The ciphersuite of a private KeyPackage a sibling handed this device. */
    private fun PrivateKeyPackages.Held.ciphersuite(): Int = runCatching { KeyPackageUtils.decodeKeyPackage(keyPackage).cipherSuite }.getOrDefault(MlsCiphersuite.DEFAULT.id)

    /** [madeSlots] of the trusted device group; empty without one. */
    private suspend fun madeSlots(): Set<HexKey> {
        val roster = roster() ?: return emptySet()
        val view = deviceGroup()?.view() ?: return emptySet()
        return madeSlots(view, roster)
    }

    /**
     * The device group's leaf that signs with [key]: the device whose entry holds the key, whatever its
     * tag says (`device-roster-v1.md` "Key binding").
     */
    private fun leafOfKey(
        view: GroupView,
        key: HexKey?,
    ): Int? = key?.let { k -> (0 until view.leafCount).firstOrNull { view.leafNode(it)?.signatureKey?.toHexKey() == k } }

    // =================================================================================================
    // Linking: existing device
    // =================================================================================================

    private class Founding(
        val groupId: ByteArray,
        val leaf: CurrentProfileGroupFactory.LeafIdentity,
        val leafTagKey: ByteArray,
        val tagSeed: ByteArray,
    )

    /** The ciphersuites this device runs: its manager's, else what its group manager lists. */
    private fun supportedCiphersuites(): List<Int> = manager?.supportedCiphersuites ?: groupManager.supportedCiphersuites

    /** Memory only: a restart between the Confirm and the founding Add abandons the link. */
    private var founding: Founding? = null

    /**
     * What this device's Confirm names: the trusted device group and its own leaf's signature key
     * there, or a fresh 16-byte group id and the key it will create the group with.
     */
    suspend fun confirmTarget(): Pair<HexKey, HexKey> = confirmTarget(MlsCiphersuite.DEFAULT)

    /**
     * Whether this device can link a KeyPackage of [ciphersuite]: it runs the suite, and a trusted
     * device group it is in runs the same one (`features/device-group.md`, "Before answering").
     * A request that fails this is one to end as `cannot_link` before answering it.
     */
    suspend fun canLink(ciphersuite: MlsCiphersuite): Boolean = linkRefusal(ciphersuite) == null

    /** Why a sign-in cannot be linked here, before answering it (MDK `ciphersuite_refusal`, mdk#4237). */
    enum class LinkRefusal {
        /** The KeyPackage is not at the device group's ciphersuite, or lacks what the device group requires: `cannot_link`. */
        CANNOT_LINK,

        /**
         * No device group yet, and this device founds one only at its post-quantum suite, which the
         * sign-in's KeyPackage is not at: the other device needs an update first.
         */
        UPDATE_NEW_DEVICE,

        /** The sign-in's KeyPackage is at a post-quantum suite this device does not run: update this device. */
        UPDATE_THIS_DEVICE,
    }

    /**
     * The ciphersuite of the device group a first link founds: this device's strongest, so `0x0020`
     * once post-quantum is on, with no classical fallback (MDK `device_group_founding_ciphersuite`).
     */
    fun foundingCiphersuite(): Int = MlsCiphersuite.preferenceOrder(supportedCiphersuites()).first()

    /**
     * Null when this device can link a KeyPackage of [ciphersuite] (and, given, [keyPackage]): with a
     * device group, it is at that group's suite; without one, at [foundingCiphersuite]. A post-quantum
     * device group also needs the linked leaf to carry `0x800d` and a valid `0x8011`
     * (MDK `device_group_founding_profile`). Otherwise the refusal to show; the new device hears
     * each as `cannot_link`.
     */
    suspend fun linkRefusal(
        ciphersuite: MlsCiphersuite,
        keyPackage: MlsKeyPackage? = null,
    ): LinkRefusal? {
        val supported = supportedCiphersuites()
        val existing =
            trust()
                .trustedNostrGroupId
                ?.let { groupManager.getGroup(it) }
                ?.cipherSuite
                ?.id
        val linkSuite = if (existing != null) existing.takeIf { it in supported } else foundingCiphersuite()
        if (linkSuite == null || ciphersuite.id != linkSuite || ciphersuite.engine == null) {
            if (existing != null) return LinkRefusal.CANNOT_LINK
            return when {
                ciphersuite.id !in supported && ciphersuite.isPostQuantum -> LinkRefusal.UPDATE_THIS_DEVICE
                MlsCiphersuite.fromId(foundingCiphersuite())?.isPostQuantum == true -> LinkRefusal.UPDATE_NEW_DEVICE
                else -> LinkRefusal.CANNOT_LINK
            }
        }
        if (keyPackage != null && ciphersuite.isPostQuantum && manager?.pqIdentity != null && !carriesPqDeviceGroupProfile(keyPackage, ciphersuite)) return LinkRefusal.CANNOT_LINK
        return null
    }

    /** A post-quantum device group's linked KeyPackage advertises `0x800d` and carries a valid `0x8011`. */
    private fun carriesPqDeviceGroupProfile(
        keyPackage: MlsKeyPackage,
        ciphersuite: MlsCiphersuite,
    ): Boolean =
        AccountDevicesV1.COMPONENT_ID in AccountDevicesV1.advertised(keyPackage.leafNode.extensions) &&
            AccountIdentityProofs.carriesValidV3(keyPackage.leafNode, ciphersuite)

    /**
     * [confirmTarget] for a link whose confirmed KeyPackage is of [ciphersuite]. A device group's
     * ciphersuite is that KeyPackage's (`features/device-group.md`, "Before answering"), so a group
     * this device founds is created on it, and the key named is one of its signature scheme. A
     * trusted device group of another suite cannot take the KeyPackage: refused.
     */
    suspend fun confirmTarget(ciphersuite: MlsCiphersuite): Pair<HexKey, HexKey> {
        requireNotNull(ciphersuite.engine) { "ciphersuite ${ciphersuite.code} is not one this device runs" }
        val t = trust()
        t.trustedNostrGroupId?.let { nostrId ->
            val group = checkNotNull(groupManager.getGroup(nostrId)) { "the trusted device group is not loaded" }
            require(group.cipherSuite.id == ciphersuite.id) { "the device group runs another ciphersuite than ${ciphersuite.code}" }
            val key = checkNotNull(group.view().leafNode(group.view().myLeafIndex)).signatureKey
            return group.groupId.toHexKey() to key.toHexKey()
        }
        val f =
            founding?.takeIf { it.leaf.ciphersuite == ciphersuite } ?: run {
                val tagSeed = RandomInstance.bytes(32)
                val leafTagKey = RandomInstance.bytes(32)
                val ownSlotBytes = ownSlot.hexToByteArray()
                // The founder's leaf carries the account's 0x8011 like every new group's.
                val pqIdentity = manager?.pqKeyPairOrNull()
                Founding(
                    groupId = RandomInstance.bytes(16),
                    leaf =
                        CurrentProfileGroupFactory.newLeafIdentity(signer, ciphersuite, CurrentProfileGroupFactory.DEVICE_GROUP_SUPPORTED_COMPONENTS, pqIdentity) { key ->
                            listOf(ComponentData(DeviceTagV1.COMPONENT_ID, DeviceTagV1.produce(leafTagKey, ownSlotBytes, key, tagSeed, suite = checkNotNull(ciphersuite.engine)).encode()))
                        },
                    leafTagKey = leafTagKey,
                    tagSeed = tagSeed,
                ).also { founding = it }
            }
        return f.groupId.toHexKey() to
            f.leaf.keyPair.publicKey
                .toHexKey()
    }

    /** A staged device-group Commit and the Welcome it carries, if it added a device. */
    class Staged(
        val nostrGroupId: HexKey,
        val staged: MlsGroupManager.StagedCommit,
        /** The founding Add of the device group: merged locally, nothing to publish. */
        val isFounding: Boolean = false,
        /** For an Add under a link: the KeyPackage event its kind 444 Welcome names. */
        val linkKeyPackageEventId: HexKey? = null,
        /** That KeyPackage, decoded: one with a `0x8014` wrap key gets a kind 442 Welcome instead. */
        val linkKeyPackage: MlsKeyPackage? = null,
    ) {
        val welcomeBytes: ByteArray? get() = staged.result.welcomeBytes
        val framedCommitBytes: ByteArray get() = staged.result.framedCommitBytes
    }

    /**
     * After the new device's Confirm verified ([link]): add exactly the confirmed KeyPackage
     * ([keyPackageMessage], whose publication slot is [newDeviceSlot]) with its roster entry, creating
     * the device group first if this device trusts none. Publish, then [applyStaged].
     */
    suspend fun approve(
        link: ConfirmedLink,
        keyPackageMessage: ByteArray,
        newDeviceSlot: HexKey,
        label: String,
        now: Long,
        settings: Int = DeviceEntryV1.ADD_TO_ALL_CHATS or DeviceEntryV1.BRING_HISTORY,
        client: String = "",
        platform: String = "",
        /** This device's own label, when this approval founds the device group; ignored otherwise. */
        ownLabel: String = "",
    ): Staged {
        val keyPackage = KeyPackageUtils.decodeKeyPackage(keyPackageMessage)
        check(keyPackage.reference().toHexKey() == link.keyPackageRef) { "A device group adds only the KeyPackage the link confirmed" }
        val t = trust()
        check(t.pendingLink == null) { "A device waiting for its own link answers no request" }
        check(t.move == null) { "A device moving to another device group answers no request" }
        val nostrId = t.trustedNostrGroupId ?: create(link, now, ownLabel)
        val group = checkNotNull(groupManager.getGroup(nostrId))
        check(group.groupId.toHexKey() == link.deviceGroupId) { "The link names another group" }
        val roster = checkNotNull(DeviceRosterRules.rosterOf(group.view().extensions)) { "The device group has no roster" }
        check(roster.device(newDeviceSlot) == null && roster.rejectedSlot(newDeviceSlot) == null) { "The slot is already in the roster" }
        check(roster.devices.size < AccountDevicesV1.MAX_LEAVES_PER_ACCOUNT) { "The account has as many devices as a roster holds" }

        val entry =
            DeviceEntryV1(
                slot = newDeviceSlot,
                label = label,
                renameId = RandomInstance.bytes(DeviceRosterV1.RENAME_ID_SIZE).toHexKey(),
                client = client,
                platform = platform,
                linkedAt = now,
                linkedBy = ownSlot,
                settings = settings,
                announcedKeyPackage = link.keyPackageRef,
                // `device-roster-v1.md` "Key binding" (marmot#521): the Add binds the leaf it adds.
                tagSignatureKey = keyPackage.leafNode.signatureKey.toHexKey(),
            )
        val update = DeviceRosterUpdateV1(listOf(RosterOperationV1.SetDevice(entry))).encode()
        val isFounding = group.epoch == 0L
        val groupSuite = MlsCiphersuite.fromId(group.cipherSuite.id)
        // A post-quantum device group requires 0x800d and {0x8011} of every leaf (mdk#4237), so it
        // takes only a KeyPackage that carries both. A manager with no account key (a bare test
        // harness) founds without the requirement, so it does not ask it either.
        if (groupSuite?.isPostQuantum == true && manager?.pqIdentity != null) check(carriesPqDeviceGroupProfile(keyPackage, groupSuite)) { "A post-quantum device group adds only a KeyPackage with 0x800d and a valid 0x8011" }
        val requireAccountDevices = isFounding && AccountDevicesV1.COMPONENT_ID in AccountDevicesV1.advertised(keyPackage.leafNode.extensions)
        val requirePqIdentity = isFounding && foundingRequiresPqIdentity(group, keyPackage)
        val staged =
            groupManager.stageOwn(nostrId) { clone ->
                clone.proposeAdd(keyPackage.toTlsBytes())
                if (requireAccountDevices || requirePqIdentity) {
                    // The ordinary creation rule (`protocol-core/group-setup.md`): every founder supports 0x800d.
                    val required = ComponentsList.supportedOrRequired(clone.appDataDictionary()).toMutableSet()
                    if (requireAccountDevices) required.add(AccountDevicesV1.COMPONENT_ID)
                    if (requirePqIdentity) {
                        required.add(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)
                        required.remove(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)
                    }
                    clone.proposeAppDataUpdate(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(required))
                }
                clone.proposeAppDataUpdate(DeviceRosterV1.COMPONENT_ID, update)
                clone.commit()
            }
        val approval = DeviceGroupTrust.Approval(newDeviceSlot, now, DeviceGroupTrust.Outcome.PENDING, keyPackage.leafNode.signatureKey.toHexKey())
        saveTrust(trust().let { it.copy(approvals = it.approvals.filterNot { a -> a.slot == newDeviceSlot } + approval) })
        return Staged(nostrId, staged, isFounding = isFounding, linkKeyPackageEventId = link.keyPackageEventId, linkKeyPackage = keyPackage)
    }

    /**
     * Whether the founding Add of [group] makes the device group require `{0x8011}`: under
     * [MarmotManager.NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY], when the founder's leaf and the
     * new device's KeyPackage both carry a valid `0x8011` ("New group selection"). MDK founds a
     * post-quantum device group on `{0x8011}` the same way.
     */
    private fun foundingRequiresPqIdentity(
        group: MlsGroup,
        keyPackage: MlsKeyPackage,
    ): Boolean {
        val m = manager ?: return false
        val suite = MlsCiphersuite.fromId(group.cipherSuite.id) ?: return false
        // A post-quantum device group requires {0x8011} by name, whatever the chat selection (mdk#4237).
        if (m.pqIdentity == null || (!suite.isPostQuantum && m.newGroupPqSelection != MarmotManager.NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY)) return false
        if (group.members().any { !AccountIdentityProofs.carriesValidV3(it.second, suite) }) return false
        val keyPackageSuite = AccountIdentityProofV2.ciphersuiteOf(keyPackage) ?: return false
        return AccountIdentityProofs.carriesValidV3(keyPackage.leafNode, keyPackageSuite)
    }

    /** Where a device group made now lives: the provider's relays, else the configured ones. */
    private suspend fun currentRelays(): List<String> =
        relayProvider
            ?.let { provider -> runCatching { provider() }.getOrNull() }
            ?.filter { runCatching { NostrRoutingV1.requireValidRelayUrl(it) }.isSuccess }
            ?.distinct()
            ?.take(NostrRoutingV1.MAX_RELAYS)
            ?.takeIf { it.isNotEmpty() }
            ?: relays

    @Deprecated("Kept for binary compatibility", level = DeprecationLevel.HIDDEN)
    suspend fun approve(
        link: ConfirmedLink,
        keyPackageMessage: ByteArray,
        newDeviceSlot: HexKey,
        label: String,
        now: Long,
        settings: Int,
        client: String,
        platform: String,
    ): Staged = approve(link, keyPackageMessage, newDeviceSlot, label, now, settings, client, platform, "")

    private suspend fun create(
        link: ConfirmedLink,
        now: Long,
        ownLabel: String,
    ): HexKey {
        val f = checkNotNull(founding) { "No Confirm named a group to create" }
        check(
            f.groupId.toHexKey() == link.deviceGroupId && f.leaf.keyPair.publicKey
                .toHexKey() == link.welcomeSenderKey,
        ) {
            "The link does not name the group this device offered to create"
        }
        val tagKey = tagPublicKey(f.tagSeed, checkNotNull(f.leaf.ciphersuite.engine))
        val ownEntry =
            DeviceEntryV1(
                slot = ownSlot,
                label = ownLabel,
                renameId = RandomInstance.bytes(DeviceRosterV1.RENAME_ID_SIZE).toHexKey(),
                client = client,
                platform = platform,
                linkedAt = now,
                tagSignatureKey = tagKey.toHexKey(),
                historyKey = HistoryKeys.publicKeyHex(f.tagSeed, checkNotNull(f.leaf.ciphersuite.engine)),
            )
        val roster = DeviceRosterV1(f.leafTagKey.toHexKey(), listOf(ownEntry), ownRejectionsForRoster())
        val nostrId = RandomInstance.bytes(32)
        val dictionary =
            MarmotGroupState
                .buildDictionary(
                    adminPolicy = AdminPolicyV1.of(listOf(signer.pubKey.hexToByteArray())),
                    routing = NostrRoutingV1.of(nostrId, currentRelays()),
                    lifecycle = GroupLifecycleV1.ACTIVE,
                    extraRequiredComponents = listOf(DeviceRosterV1.COMPONENT_ID),
                ).with(DeviceRosterV1.COMPONENT_ID, roster.encode())
        val group =
            MlsGroup.create(
                identity = signer.pubKey.hexToByteArray(),
                signingKey = f.leaf.keyPair.privateKey,
                initialExtensions = listOf(dictionary.toExtension()),
                leafExtensions = f.leaf.leafExtensions,
                policy = MarmotGroupPolicy,
                capabilities = MarmotCapabilities.currentProfileLeaf(CurrentProfileGroupFactory.advertisedCiphersuites(f.leaf.ciphersuite, supportedCiphersuites())),
                cipherSuite = checkNotNull(f.leaf.ciphersuite.engine),
                requiredCapabilities = MarmotCapabilities.currentProfileRequired(),
                groupId = f.groupId,
            )
        val nostrHex = nostrId.toHexKey()
        if (manager != null) manager.adoptCreatedDeviceGroup(nostrHex, group) else groupManager.adoptGroup(nostrHex, group)
        saveTrust(trust().copy(trustedGroupId = f.groupId.toHexKey(), trustedNostrGroupId = nostrHex, tagSigningSeed = f.tagSeed.toHexKey(), ownRejections = emptyList()))
        founding = null
        return nostrHex
    }

    /** A founding roster carries the rejections this device kept while it had no device group. */
    private suspend fun ownRejectionsForRoster(): List<RejectedSlotV1> =
        trust()
            .ownRejections
            .filter { it.slot != ownSlot }
            .sortedBy { it.slot }
            .map { RejectedSlotV1(it.slot, RejectionReasonV1.NOT_ME, it.time) }

    // =================================================================================================
    // Linking: new device
    // =================================================================================================

    /** After this device's Confirm went out: keep the link until its Welcome joins or 600 s pass. */
    suspend fun recordLink(
        link: ConfirmedLink,
        now: Long,
    ) {
        saveTrust(trust().copy(pendingLink = DeviceGroupTrust.PendingLink(link, now + LINK_WAIT_SECS)))
    }

    /** A Cancel for the link's session withdraws the link, unless its Welcome already joined. */
    suspend fun cancelLink(sessionId: HexKey) {
        val t = trust()
        if (t.pendingLink?.link?.sessionId == sessionId) saveTrust(t.copy(pendingLink = null))
    }

    /**
     * Joins [welcomeBytes] only if it is the pending link's: into the link's group, from the leaf the
     * link named, consuming the link's KeyPackage ([bundle]), into a group that requires `0x800e`. A
     * refused Welcome changes nothing and uses up neither the KeyPackage nor the group id.
     */
    suspend fun joinLinkWelcome(
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
        now: Long,
    ): HexKey {
        val t = trust()
        val pending = checkNotNull(t.pendingLink) { "No link waits for a Welcome" }
        check(now < pending.waitUntil) { "The link's wait has ended" }
        check(bundle.keyPackage.reference().toHexKey() == pending.link.keyPackageRef) { "The Welcome is not for the link's KeyPackage" }
        val joined = MlsGroup.processWelcome(welcomeBytes, bundle, DeviceGroupLinkJoinPolicy(pending.link))
        check(joined.groupId.toHexKey() == pending.link.deviceGroupId) { "The Welcome joins another group than the link's" }
        val nostrId = checkNotNull(joined.currentNostrGroupId()) { "The device group carries no routing" }
        val restored = MlsGroup.restore(joined.saveState(), MarmotGroupPolicy)
        if (manager != null) manager.adoptJoinedDeviceGroup(nostrId, restored) else groupManager.adoptGroup(nostrId, restored)
        if (t.trustsDeviceGroup && !t.unlinked) {
            // `Moving between device groups`: joining records the destination admission; the original
            // group stays the sole trusted one until the move is made.
            saveTrust(t.copy(pendingLink = null, move = DeviceGroupTrust.Move(pending.link.deviceGroupId, nostrId, linkTagSeed(bundle).toHexKey(), pending.link.keyPackageRef)))
            refresh()
            return nostrId
        }
        saveTrust(
            t.copy(
                trustedGroupId = pending.link.deviceGroupId,
                trustedNostrGroupId = nostrId,
                tagSigningSeed = linkTagSeed(bundle).toHexKey(),
                pendingLink = null,
                linkedKeyPackageRef = pending.link.keyPackageRef,
                unlinked = false,
            ),
        )
        refresh()
        return nostrId
    }

    /**
     * The new device's tag signing key is the signature key of the leaf the link added, the
     * confirmed KeyPackage's: MDK takes a link as made only when the first Commit sets exactly
     * that key as `tag_signature_key` (`marmot-app` `link_verdict`), and finds the device's
     * pre-link leaves by it ("Adding the new device to chats"). The spec lets each device make
     * its own pair; reusing the leaf's is the choice both readings accept.
     */
    private fun linkTagSeed(bundle: KeyPackageBundle): ByteArray {
        val seed = bundle.signaturePrivateKey.copyOfRange(0, 32)
        val suite = MlsCipherSuite.forIdOrNull(bundle.keyPackage.cipherSuite) ?: MlsCipherSuite.DEFAULT
        return if (tagPublicKey(seed, suite).contentEquals(bundle.keyPackage.leafNode.signatureKey)) seed else RandomInstance.bytes(32)
    }

    /** Whether [keyPackageEventId] is the KeyPackage this device's pending link reserved. */
    fun isReservedForLink(keyPackageEventId: HexKey?): Boolean = keyPackageEventId != null && cached?.pendingLink?.link?.keyPackageEventId == keyPackageEventId

    /** [joinLinkWelcome] for a kind 444 that names the link's KeyPackage, with the bundle this device holds for it. */
    suspend fun joinLinkWelcome(welcomeBytes: ByteArray): HexKey {
        val m = checkNotNull(manager)
        val ref = checkNotNull(trust().pendingLink) { "No link waits for a Welcome" }.link.keyPackageRef
        val bundle = checkNotNull(m.keyPackageRotationManager.findBundleByRef(ref.hexToByteArray())) { "The link's KeyPackage is not held" }
        val id = joinLinkWelcome(welcomeBytes, bundle, TimeUtils.now())
        m.keyPackageRotationManager.markConsumedByRef(bundle.keyPackage.reference())
        return id
    }

    /**
     * The new device's first Commit: an UpdatePath leaf tagged under its `tag_signature_key`, with its
     * own roster entry when a field of it changes (its history key, or the key itself after an
     * approver from before marmot#521 left it out); a self-update otherwise. Publish, then
     * [applyStaged].
     */
    suspend fun stageFirstCommit(): Staged =
        lock.withLock {
            val t = trust()
            // A moving device makes its first Commit in the destination, under the destination's seed.
            val nostrId = t.move?.nostrGroupId ?: checkNotNull(t.trustedNostrGroupId) { "No device group is trusted" }
            val seed = checkNotNull(t.move?.tagSigningSeed ?: t.tagSigningSeed).hexToByteArray()
            val group = checkNotNull(groupManager.getGroup(nostrId))
            val view = group.view()
            val roster = checkNotNull(DeviceRosterRules.rosterOf(view.extensions))
            val entry = checkNotNull(roster.device(ownSlot)) { "The roster does not list this device" }
            val tagPublic = tagPublicKey(seed, group.cipherSuite).toHexKey()
            // `Key binding`: no Commit changes a key the roster holds.
            check(entry.tagSignatureKey == null || entry.tagSignatureKey == tagPublic) { "The roster binds this device to another key" }
            val leaf = checkNotNull(view.leafNode(view.myLeafIndex))
            val tag = DeviceTagV1.produce(roster.leafTagKey.hexToByteArray(), ownSlot.hexToByteArray(), leaf.signatureKey, seed, suite = group.cipherSuite)
            val updated = withOwnFields(entry, seed, group.cipherSuite).copy(tagSignatureKey = tagPublic)
            val update = if (updated != entry) DeviceRosterUpdateV1(listOf(RosterOperationV1.SetDevice(updated))).encode() else null
            val staged =
                groupManager.stageOwn(nostrId) { clone ->
                    val v = clone.view()
                    clone.advertiseInNextCommit(checkNotNull(v.leafCapabilities(v.myLeafIndex)), withTag(leaf.extensions, tag))
                    if (update != null) clone.proposeAppDataUpdate(DeviceRosterV1.COMPONENT_ID, update)
                    clone.commit()
                }
            return@withLock Staged(nostrId, staged)
        }

    /**
     * Whether this device joined a device group through its link (a new link, or a move's destination)
     * and its first Commit is still to make: its leaf there does not read as its own yet. The Add that
     * linked it already set its `tag_signature_key` (marmot#521), so the key says nothing about it.
     */
    suspend fun firstCommitDue(): Boolean {
        val t = trust()
        val nostrId = t.move?.nostrGroupId ?: t.trustedNostrGroupId?.takeIf { !t.unlinked } ?: return false
        val group = groupManager.getGroup(nostrId) ?: return false
        if (!group.isLocalMember()) return false
        val view = group.view()
        val roster = DeviceRosterRules.rosterOf(view.extensions) ?: return false
        roster.device(t.ownSlot) ?: return false
        val leaf = view.leafNode(view.myLeafIndex) ?: return false
        return DeviceTagV1.read(leaf, roster, tagSuite()) != DeviceTagV1.Claim.Device(t.ownSlot)
    }

    // =================================================================================================
    // Roster commits: link failure, slot announcements, removal, sign-out, rejections
    // =================================================================================================

    private suspend fun stageRosterUpdate(
        removeLeaves: List<Int>,
        ops: List<RosterOperationV1>,
        group: HexKey? = null,
    ): Staged {
        val nostrId = group ?: checkNotNull(trust().trustedNostrGroupId) { "No device group is trusted" }
        val update = DeviceRosterUpdateV1.of(ops).encode()
        val staged =
            groupManager.stageOwn(nostrId) { clone ->
                removeLeaves.sorted().forEach { clone.proposeRemove(it) }
                clone.proposeAppDataUpdate(DeviceRosterV1.COMPONENT_ID, update)
                clone.commit()
            }
        return Staged(nostrId, staged)
    }

    /**
     * `A link that is not taken up`: each link this device approved whose new device has not made its
     * first Commit 3600 s after `linked_at` fails, and this device undoes it with one Commit that
     * removes the new device's leaf and, with `remove_device` alone, its entry. Publish, then
     * [applyStaged]. Null when nothing is due.
     */
    suspend fun checkLinkDeadlines(now: Long): Staged? =
        lock.withLock {
            val t = trust()
            val roster = roster() ?: return@withLock null
            val due = t.approvals.filter { it.outcome == DeviceGroupTrust.Outcome.PENDING && now >= it.linkedAt + FIRST_COMMIT_DEADLINE_SECS }
            val failed = t.approvals.filter { it.outcome == DeviceGroupTrust.Outcome.FAILED } + due.map { it.copy(outcome = DeviceGroupTrust.Outcome.FAILED) }
            if (due.isNotEmpty()) saveTrust(t.copy(approvals = t.approvals.map { a -> if (a in due) a.copy(outcome = DeviceGroupTrust.Outcome.FAILED) else a }))
            val undo = failed.filter { roster.device(it.slot)?.linkedBy == ownSlot }
            if (undo.isEmpty()) return@withLock null
            val view = checkNotNull(deviceGroup()).view()
            val leaves = undo.mapNotNull { a -> (0 until view.leafCount).firstOrNull { view.leafNode(it)?.signatureKey?.toHexKey() == a.leafSignatureKey } }
            return@withLock stageRosterUpdate(leaves, undo.map { RosterOperationV1.RemoveDevice(it.slot) })
        }

    /** Whether this device must announce [keyPackageRef] in its roster entry before publishing it. */
    suspend fun announcementNeeded(keyPackageRef: HexKey): Boolean {
        val roster = roster() ?: return false
        return roster.device(ownSlot)?.announcedKeyPackage != keyPackageRef
    }

    /**
     * `Slot announcements`: the Commit that names [keyPackageRef] in this device's own entry, every
     * other field unchanged. The device publishes that KeyPackage only once this Commit is applied.
     */
    suspend fun stageAnnouncement(keyPackageRef: HexKey): Staged =
        lock.withLock {
            val entry = checkNotNull(roster()?.device(ownSlot)) { "The roster does not list this device" }
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(withOwnFields(entry).copy(announcedKeyPackage = keyPackageRef))))
        }

    /**
     * This device's own entry with its current `client`, `platform` and history key; every other
     * field, `label`, `settings` and `rename_id` included, as the roster holds it.
     */
    private suspend fun withOwnFields(
        entry: DeviceEntryV1,
        seed: ByteArray? = null,
        /** The device group's ciphersuite, whose KEM the history key is under (`account-sync.md`). */
        suite: MlsCipherSuite = tagSuite(),
    ): DeviceEntryV1 {
        val tagSeed = seed ?: trust().tagSigningSeed?.hexToByteArray()
        return entry.copy(
            client = client,
            platform = platform,
            historyKey = tagSeed?.let { HistoryKeys.publicKeyHex(it, suite) } ?: entry.historyKey,
        )
    }

    /**
     * The update of this device's own entry when its `client`, `platform` or history key is not what
     * the roster holds (`account-sync.md` "History keys": a device whose entry has none writes its
     * own). Null when the entry is current, untagged yet, or no device group is trusted. A KeyPackage
     * announcement ([stageAnnouncement]) carries the same fields, so this is only for a device that
     * announces nothing for a while.
     */
    suspend fun stageOwnEntryRefresh(): Staged? =
        lock.withLock {
            val entry = roster()?.device(ownSlot) ?: return@withLock null
            if (entry.tagSignatureKey == null || !ownLeafTagged()) return@withLock null
            val current = withOwnFields(entry)
            if (current == entry) return@withLock null
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(current)))
        }

    /**
     * A user's rename of [slot], its own entry included (`Labels, clients and platforms`): the Commit
     * that sets the entry's `label` and a fresh `rename_id`, every other field as the roster holds it.
     * Null when the label is already [label]. Publish, then [applyStaged].
     *
     * The edit is kept, from before its Commit goes out, with the `rename_id` it writes and the one it
     * replaces, so a fork that drops it is noticed and the rename made again ([stageEditRecovery]).
     */
    suspend fun stageRename(
        slot: HexKey,
        label: String,
    ): Staged? =
        lock.withLock {
            val entry = checkNotNull(roster()?.device(slot)) { "The roster does not list that device" }
            loadWork()
            if (entry.label == label) {
                // The roster already reads as the user wants: an earlier lost edit to another label is cancelled.
                if (edits.removeAll { it.slot == slot && entry.renameId !in it.written }) saveWork()
                return@withLock null
            }
            val renameId = RandomInstance.bytes(DeviceRosterV1.RENAME_ID_SIZE).toHexKey()
            val renamed = entry.copy(label = label, renameId = renameId)
            val staged = stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(renamed)))
            if (!workLoaded) return@withLock staged
            val earlier = edits.firstOrNull { it.slot == slot }
            val replaced = LinkedHashSet<HexKey>()
            // The entry still holds an id the earlier edit kept: that edit's ids stand in for it now.
            if (earlier != null && (entry.renameId in earlier.written || entry.renameId in earlier.replaced)) {
                replaced.addAll(earlier.replaced)
                replaced.addAll(earlier.written)
            }
            // Last, so trimming never forgets the id the entry held when this edit was built.
            entry.renameId?.let {
                replaced.remove(it)
                replaced.add(it)
            }
            edits.removeAll { it.slot == slot }
            edits.add(DeviceGroupWork.KeptEdit(slot, label, null, listOf(renameId), replaced.toList().takeLast(MAX_KEPT_RENAME_IDS)))
            saveWork()
            return@withLock staged
        }

    /**
     * User-edit recovery (`Labels, clients and platforms`): reads where each kept rename stands from the
     * entry's `rename_id`, while the device group is `Stable` with no Commit of this device unresolved.
     * One this device wrote: the edit applied, and is kept in case a later fork drops it. One it
     * replaced: the edit lost a fork and no other edit followed, so it is made again with a fresh
     * `rename_id` (the Commit returned; publish, then [applyStaged]) unless the entry already holds the
     * label. Any other: another user edit won and stands, and the kept edit is dropped, as is one for
     * a device the roster no longer lists. Null when there is nothing to make again.
     */
    suspend fun stageEditRecovery(): Staged? =
        lock.withLock {
            if (!loadWork()) return@withLock null
            if (edits.isEmpty()) return@withLock null
            val nostrId = trust().trustedNostrGroupId ?: return@withLock null
            val m = manager
            if (m != null && m.lifecycle(nostrId) != GroupLifecycleState.STABLE) return@withLock null
            val roster = roster() ?: return@withLock null
            var changed = false
            var again: Pair<DeviceGroupWork.KeptEdit, DeviceEntryV1>? = null
            for (edit in edits.toList()) {
                val entry = roster.device(edit.slot)
                val id = entry?.renameId
                when {
                    entry == null || id == null -> {
                        edits.remove(edit)
                        changed = true
                    }

                    id in edit.written -> {}

                    id in edit.replaced -> {
                        if (entry.label != edit.label && again == null) again = edit to entry
                    }

                    else -> {
                        edits.remove(edit)
                        changed = true
                    }
                }
            }
            val (edit, entry) =
                again ?: run {
                    if (changed) saveWork()
                    return@withLock null
                }
            val renameId = RandomInstance.bytes(DeviceRosterV1.RENAME_ID_SIZE).toHexKey()
            edits[edits.indexOf(edit)] = edit.copy(written = (edit.written + renameId).takeLast(MAX_KEPT_RENAME_IDS))
            saveWork()
            Log.d(TAG) { "a rename of ${edit.slot.take(8)} lost a fork; making it again" }
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(entry.copy(label = edit.label, renameId = renameId))))
        }

    /** The user edits this device keeps for recovery, by slot and label (for tests and diagnostics). */
    fun keptEdits(): List<Pair<HexKey, String>> = edits.map { it.slot to it.label }

    /**
     * The account's relays changed: the Commit that moves the trusted device group's routing to
     * [relays] (sorted, at most 16), its `nostr_group_id` kept. Null when it already lists exactly
     * those, when none is valid, or when no device group is trusted. Publish (to the relays the
     * siblings listen on now), then [applyStaged]; the group's traffic follows the new routing.
     */
    suspend fun stageRelays(relays: Collection<String>): Staged? =
        lock.withLock {
            val nostrId = trust().trustedNostrGroupId ?: return@withLock null
            val group = groupManager.getGroup(nostrId) ?: return@withLock null
            val current = AppDataDictionary.fromExtensionsOrEmpty(group.view().extensions)[NostrRoutingV1.COMPONENT_ID]?.let { NostrRoutingV1.decode(it) } ?: return@withLock null
            val wanted =
                relays
                    .filter { runCatching { NostrRoutingV1.requireValidRelayUrl(it) }.isSuccess }
                    .distinct()
                    .sorted()
                    .take(NostrRoutingV1.MAX_RELAYS)
            if (wanted.isEmpty() || wanted == current.relays) return@withLock null
            val routing = NostrRoutingV1(current.nostrGroupId, wanted)
            val staged =
                groupManager.stageOwn(nostrId) { clone ->
                    clone.proposeAppDataUpdate(NostrRoutingV1.COMPONENT_ID, routing.encode())
                    clone.commit()
                }
            return@withLock Staged(nostrId, staged)
        }

    /**
     * `The removal Commit`: the sibling's tagged leaf out, `remove_device`, then a `removed` record with
     * the decision's time and the entry's key. The decision is kept until the roster no longer lists the
     * slot. Publish, then [applyStaged], then [removeGoneDevicesFromChats].
     */
    suspend fun stageRemoveDevice(
        slot: HexKey,
        now: Long,
    ): Staged =
        lock.withLock {
            check(slot != ownSlot) { "A device never removes itself: it signs out" }
            val nostrId = checkNotNull(trust().trustedNostrGroupId)
            val roster = checkNotNull(roster())
            val entry = checkNotNull(roster.device(slot)) { "The roster does not list that device" }
            val tagKey = checkNotNull(entry.tagSignatureKey) { "A device whose link may still fail is not removed" }
            check(slot in madeSlots()) { "A device whose link may still fail is not removed" }
            val t = trust()
            val decidedAt = t.removalDecisions.firstOrNull { it.slot == slot }?.time ?: now
            saveTrust(t.copy(removalDecisions = t.removalDecisions.filterNot { it.slot == slot } + DeviceGroupTrust.SlotTime(slot, decidedAt)))
            // `Key binding`: the leaf that signs with the entry's key goes, whatever its tag says.
            val leaf = deviceGroup()?.view()?.let { leafOfKey(it, tagKey) } ?: leafClaims(nostrId).firstOrNull { it.second == DeviceTagV1.Claim.Device(slot) }?.first
            return@withLock stageRosterUpdate(
                listOfNotNull(leaf),
                listOf(RosterOperationV1.RemoveDevice(slot), RosterOperationV1.SetRejectedSlot(RejectedSlotV1(slot, RejectionReasonV1.REMOVED, decidedAt, tagKey))),
            )
        }

    /**
     * `device-roster-v1.md` "State": a `removed` record goes once 30 days have passed since its
     * `rejected_at`. The Commit that drops every such record, or null when none is due.
     */
    suspend fun expireRemovedRecords(now: Long): Staged? =
        lock.withLock {
            val due = roster()?.rejectedSlots.orEmpty().filter { it.reason == RejectionReasonV1.REMOVED && now >= it.rejectedAt + REMOVED_RECORD_SECS }
            if (due.isEmpty()) return@withLock null
            return@withLock stageRosterUpdate(emptyList(), due.map { RosterOperationV1.RemoveRejectedSlot(it.slot) })
        }

    /** `Signing out` through siblings: this device's own entry set to `leaving`. Publish, then [applyStaged]. */
    suspend fun stageSignOut(): Staged =
        lock.withLock {
            val entry = checkNotNull(roster()?.device(ownSlot)) { "The roster does not list this device" }
            check(entry.tagSignatureKey != null && ownLeafTagged()) { "A device whose link is not made signs out on its own" }
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(entry.copy(status = DeviceStatusV1.LEAVING))))
        }

    /** Siblings the roster lists as `leaving` with their key: each is removed as if the user decided to. */
    suspend fun pendingDepartures(): List<HexKey> {
        val made = madeSlots()
        return roster()
            ?.devices
            .orEmpty()
            .filter { it.slot != ownSlot && it.status == DeviceStatusV1.LEAVING && it.tagSignatureKey != null && it.slot in made }
            .map { it.slot }
    }

    // =================================================================================================
    // Applying device-group Commits
    // =================================================================================================

    /** What [applyStaged] did: the Commit published, and the Welcome of a linked device's Add. */
    class Applied(
        /** The device-group Commit, already published; null for the founding Add or without a confirming relay. */
        val event: OutboundGroupEvent?,
        /** The kind 444 to this account for the new device; deliver after the Commit is canonical. */
        val welcome: WelcomeDelivery?,
    )

    /**
     * Publishes [staged] and makes it canonical (publish-before-apply, through `MarmotManager`'s
     * publish gate, so the device group forks and settles like any group), or merges the founding Add
     * locally. Without a `MarmotManager`, only installs it.
     */
    suspend fun applyStaged(staged: Staged): Applied {
        val m = manager
        var event: OutboundGroupEvent? = null
        var canonical = true
        when {
            m == null -> {
                groupManager.installState(staged.nostrGroupId, staged.staged.pendingState)
            }

            staged.isFounding -> {
                m.installDeviceGroupFounding(staged.nostrGroupId, staged.staged)
            }

            else -> {
                event = m.publishDeviceGroupCommit(staged.nostrGroupId, staged.staged)
                canonical = event != null
            }
        }
        val welcome =
            if (m != null && canonical && staged.linkKeyPackageEventId != null) {
                staged.welcomeBytes?.let { m.wrapDeviceGroupWelcome(staged.nostrGroupId, it, staged.linkKeyPackageEventId, staged.linkKeyPackage) }
            } else {
                null
            }
        refresh()
        return Applied(event, welcome)
    }

    /** Applies an inbound device-group Commit, then everything that follows from the roster it leaves. */
    suspend fun processCommit(
        nostrGroupId: HexKey,
        framedCommitBytes: ByteArray,
    ) {
        groupManager.processFramedCommit(nostrGroupId, framedCommitBytes)
        refresh()
    }

    /** Per-epoch sender claims of the device group, so app events from an older epoch read their sender then. */
    private val epochClaims = LinkedHashMap<Long, Map<Int, HexKey>>()

    /**
     * Brings everything that follows from the device group's current state up to date: links made,
     * removed slots, a removal of this device. `MarmotManager.ingest` calls it after every group event;
     * call it after anything else that may move the device group (a convergence pass).
     *
     * It stages no Commit: a Commit must be published before it applies, and only the front end
     * publishes. The ones a roster change makes due ([stageMoveFollowUp], [stageMovedCleanup],
     * [stageInactivity], …) are the front end's maintenance tick to stage, publish and [applyStaged].
     */
    suspend fun refresh() {
        withOutboxNotifyLock {
            if (cached == null) {
                startLocked()
            } else if (workLoadFailed) {
                loadWork()
            }
            val group = deviceGroup()
            val at = group?.let { "${cached?.trustedNostrGroupId}:${it.epoch}:${it.epochAuthenticator.toHexKey()}" }
            val moved = at == null || at != refreshedAt
            if (moved) recordEpochClaims()
            afterRosterChange(rosterMoved = moved)
            refreshedAt = at
            checkMove()
            reconcilePendingDeclines()
            val now = TimeUtils.now()
            reconcilePendingOutboxWork(now)
            // A delivery read before its chat's Welcome imports once the chat is held.
            if (keptDeliveries.isNotEmpty()) importKeptHistoryLocked(now)
        }
    }

    private suspend fun recordEpochClaims() {
        val group = deviceGroup() ?: return
        if (!group.isLocalMember()) return
        val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return
        val view = group.view()
        val map = HashMap<Int, HexKey>()
        for (i in 0 until view.leafCount) {
            val leaf = view.leafNode(i) ?: continue
            (DeviceTagV1.read(leaf, roster, tagSuite()) as? DeviceTagV1.Claim.Device)?.let { map[i] = it.slot }
        }
        epochClaims[group.epoch] = map
        while (epochClaims.size > EPOCH_CLAIMS_KEPT) epochClaims.remove(epochClaims.keys.first())
    }

    private suspend fun afterRosterChange(rosterMoved: Boolean = true) {
        val t = trust()
        val nostrId = t.trustedNostrGroupId ?: return
        val group = groupManager.getGroup(nostrId) ?: return
        if (!group.isLocalMember()) {
            onRemovedFromDeviceGroup(t, group)
            return
        }
        val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return
        // Links made: the new device's own first Commit tagged its leaf (marmot#521).
        val made = madeSlots(group.view(), roster)
        val approvals =
            t.approvals.map { a ->
                if (a.outcome == DeviceGroupTrust.Outcome.PENDING && a.slot in made) a.copy(outcome = DeviceGroupTrust.Outcome.MADE) else a
            }
        // Every slot a roster this device applied holds as removed, for sign-ins (MDK 2d509151).
        val removed = t.removedSlots.associateBy { it.slot }.toMutableMap()
        roster.rejectedSlots.filter { it.reason == RejectionReasonV1.REMOVED }.forEach { r -> removed[r.slot] = DeviceGroupTrust.SlotTime(r.slot, maxOf(removed[r.slot]?.time ?: 0, r.rejectedAt)) }
        val decisions = t.removalDecisions.filter { roster.device(it.slot) != null }
        // A rejection is forgotten once the roster holds the slot as a device.
        val rejections = t.ownRejections.filter { roster.device(it.slot) == null }
        val next = t.copy(approvals = approvals, removedSlots = removed.values.sortedBy { it.slot }, removalDecisions = decisions, ownRejections = rejections)
        if (next != t) saveTrust(next)
        if (rosterMoved) dropKeyPackagesOfGoneSlots(roster)
    }

    /**
     * `On the removed device` / `A link that is not taken up`: removed with no entry left for its slot
     * and having joined rather than created the group, the link failed; otherwise the user removed it
     * and the device is unlinked, acting for the account no more. Either way its copy is discarded.
     */
    private suspend fun onRemovedFromDeviceGroup(
        t: DeviceGroupTrust,
        group: MlsGroup,
    ) {
        val roster = DeviceRosterRules.rosterOf(group.view().extensions)
        val linkFailed = roster != null && roster.device(t.ownSlot) == null && roster.rejectedSlot(t.ownSlot) == null && t.linkedKeyPackageRef != null
        t.trustedNostrGroupId?.let { discard(it) }
        // A move still pending keeps going: its destination is another group (`Failure`).
        val reset = DeviceGroupTrust(ownSlot = t.ownSlot, unlinked = !linkFailed, ownRejections = t.ownRejections, firstCheckSlots = t.firstCheckSlots, move = t.move)
        saveTrust(reset)
        keyPackageStore.save(PrivateKeyPackages())
        Log.w(TAG) { if (linkFailed) "linking this device failed" else "this device was unlinked from its account" }
    }

    // =================================================================================================
    // Moving between device groups (device-group.md "Moving between device groups")
    // =================================================================================================

    /**
     * `Joining and becoming made`: once this device's first Commit in the move's destination stands
     * (the roster there lists it with its tag key, and the destination is `Stable`), the move is made,
     * and the trust record switches to the destination in one write: its ids and seed, the old
     * roster's `not_me` and `removed` records to carry ([CarriedRejection]), and the group left
     * ([DeviceGroupTrust.MovedFrom]) for the `moved` status still to commit there. Old-group work
     * (owed histories, kept edits) stays behind. Removed from the destination before that: the move
     * failed, the destination is forgotten and the original trust is left as it was.
     */
    private suspend fun checkMove() {
        moveWaitsForRoom = false
        val t = trust()
        val move = t.move ?: return
        val group = groupManager.getGroup(move.nostrGroupId)
        if (group == null || !group.isLocalMember()) {
            if (group != null) discard(move.nostrGroupId)
            saveTrust(t.copy(move = null))
            Log.w(TAG) { "moving this device to another device group failed" }
            return
        }
        val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return
        val own = roster.device(t.ownSlot) ?: return
        val tagKey = tagPublicKey(move.tagSigningSeed.hexToByteArray(), group.cipherSuite).toHexKey()
        if (own.tagSignatureKey != tagKey) return
        // The destination's Add set the key (marmot#521): the move waits for this device's first Commit there.
        if (t.ownSlot !in madeSlots(group.view(), roster, group.cipherSuite)) return
        val m = manager
        if (m != null && m.lifecycle(move.nostrGroupId) != GroupLifecycleState.STABLE) return

        val oldNostrId = t.trustedNostrGroupId?.takeIf { !t.unlinked }
        val oldRoster = oldNostrId?.let { groupManager.getGroup(it) }?.let { DeviceRosterRules.rosterOf(it.view().extensions) }
        val carried =
            oldRoster
                ?.rejectedSlots
                .orEmpty()
                .filter { it.slot != t.ownSlot }
                .map { DeviceGroupTrust.CarriedRejection(it.slot, it.reason.code, it.rejectedAt, it.tagSignatureKey) }
        val movedFrom = if (oldNostrId != null && t.trustedGroupId != null) DeviceGroupTrust.MovedFrom(t.trustedGroupId, oldNostrId) else null
        // Check outbox capacity before committing the move so a full outbox never drops destination
        // activation while clearing the pending move state. A full outbox makes the move wait for a
        // later refresh rather than throw: refresh runs after every ingested group event and every
        // applied Commit, so throwing here broke all of them until the host acknowledged its outbox.
        if (manager != null && !hasOutboxCapacity(SmallStateMessages.updates(sync().items).size + 1)) {
            Log.w(TAG) { "the move to ${move.nostrGroupId.take(8)} waits for room in the device-group outbox" }
            moveWaitsForRoom = true
            return
        }
        // `Old-group work`: clear owed histories and edits strictly before switching trust to destination.
        if (!loadWork()) return
        workLoadLock.withLock {
            val nextWork =
                DeviceGroupWork(
                    owed = emptyList(),
                    kept = keptDeliveries.map { it.toWork() },
                    edits = emptyList(),
                    attachmentKeys = attachmentKeys.map { (k, v) -> DeviceGroupWork.AttachmentKey(k.first, k.second, v) },
                )
            try {
                workStore.save(nextWork)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not clear old-group work before completing move", e)
                return
            }
            owedHistories.clear()
            edits.clear()
            pendingKeyPackageRequests.clear()
            rewindBroadcastPending = false
            broadcastRequestPending = false
        }
        saveTrust(
            DeviceGroupTrust(
                ownSlot = t.ownSlot,
                trustedGroupId = move.groupId,
                trustedNostrGroupId = move.nostrGroupId,
                tagSigningSeed = move.tagSigningSeed,
                linkedKeyPackageRef = move.linkedKeyPackageRef,
                firstCheckSlots = t.firstCheckSlots,
                ownRejections = t.ownRejections,
                movedFrom = movedFrom,
                carriedRejections = carried,
            ),
        )
        epochClaims.clear()
        claims.clear()
        inventory = null
        inventoryClosed = 0
        inventoryExpiresAt = 0
        Log.d(TAG) { "moved this device to device group ${move.nostrGroupId.take(8)}" }
        // Destination activation broadcasts the small state and asks the new siblings for theirs.
        if (manager != null) broadcastDueInternal(TimeUtils.now(), start = true, persistToOutbox = true)
    }

    /** Whether this device waits to make a move it joined ([DeviceGroupTrust.move]); it answers no pairing Request meanwhile. */
    suspend fun isMoving(): Boolean = trust().move != null

    /**
     * After a made move, the Commits it still owes, one at a time (publish, then [applyStaged]): first
     * the carried rejections into the destination roster (`What it brings`: skipped for a slot the
     * destination lists as a device, which the confirmed link overrode, or already rejects), then this
     * device's old entry set to `moved` in the group it left (`Leaving the old device group`). Once
     * `moved` stands there, or that group no longer lists this device, its copy is discarded. Null
     * when nothing is due now.
     */
    suspend fun stageMoveFollowUp(): Staged? =
        lock.withLock {
            val t = trust()
            val m = manager
            val nostrId = t.trustedNostrGroupId
            if (t.carriedRejections.isNotEmpty() && nostrId != null && !t.unlinked) {
                val roster = roster() ?: return@withLock null
                if (m == null || m.lifecycle(nostrId) == GroupLifecycleState.STABLE) {
                    t.carriedRejections.filter { roster.device(it.slot) != null }.forEach {
                        Log.d(TAG) { "a confirmed link overrode the old rejection of ${it.slot.take(8)}" }
                    }
                    val ops =
                        t.carriedRejections
                            .filter { it.slot != t.ownSlot && roster.device(it.slot) == null && roster.rejectedSlot(it.slot) == null }
                            .map { RosterOperationV1.SetRejectedSlot(RejectedSlotV1(it.slot, RejectionReasonV1.of(it.reason), it.rejectedAt, it.tagSignatureKey)) }
                    if (ops.isNotEmpty()) return@withLock stageRosterUpdate(emptyList(), ops)
                    saveTrust(t.copy(carriedRejections = emptyList()))
                }
            }
            val from = trust().movedFrom ?: return@withLock null
            val old = groupManager.getGroup(from.nostrGroupId)
            val entry = old?.takeIf { it.isLocalMember() }?.let { DeviceRosterRules.rosterOf(it.view().extensions) }?.device(t.ownSlot)
            if (old == null || entry == null) {
                // The old group's selected branch no longer includes this device: nothing is left to say there.
                if (old != null) discard(from.nostrGroupId)
                saveTrust(trust().copy(movedFrom = null))
                return@withLock null
            }
            if (m != null && m.lifecycle(from.nostrGroupId) != GroupLifecycleState.STABLE) return@withLock null
            if (entry.status == DeviceStatusV1.MOVED) {
                discard(from.nostrGroupId)
                saveTrust(trust().copy(movedFrom = null))
                Log.d(TAG) { "left the old device group ${from.nostrGroupId.take(8)}" }
                return@withLock null
            }
            // Its own inline Commit, every other field (rename_id included) kept; the old leaf keeps its key and tag.
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(entry.copy(status = DeviceStatusV1.MOVED))), from.nostrGroupId)
        }

    /**
     * An old sibling's side of a move: a device the roster lists as `moved` goes, its leaf and its
     * entry in one Commit, with no rejection recorded, no chat leaf removed and no slot deleted.
     * Null when no sibling moved, or while the device group is not `Stable`.
     */
    suspend fun stageMovedCleanup(): Staged? =
        lock.withLock {
            val nostrId = trust().trustedNostrGroupId ?: return@withLock null
            val roster = roster() ?: return@withLock null
            val moved = roster.devices.firstOrNull { it.slot != ownSlot && it.status == DeviceStatusV1.MOVED } ?: return@withLock null
            val m = manager
            if (m != null && m.lifecycle(nostrId) != GroupLifecycleState.STABLE) return@withLock null
            // `Key binding`: the leaf that signs with the entry's key goes, whatever its tag says.
            val leaf = deviceGroup()?.view()?.let { leafOfKey(it, moved.tagSignatureKey) } ?: leafClaims(nostrId).firstOrNull { it.second == DeviceTagV1.Claim.Device(moved.slot) }?.first
            return@withLock stageRosterUpdate(listOfNotNull(leaf), listOf(RosterOperationV1.RemoveDevice(moved.slot)))
        }

    /**
     * `Explicit local reset`: discards this device's copy of its device group and the link-bound state,
     * keeping its chats and account. A later link is a fresh join.
     */
    suspend fun resetLocalCopy() {
        lock.withLock {
            val t = trust()
            val discarded = t.trustedNostrGroupId
            loadOutbox()
            // Drop stale traffic for the discarded device group, but keep pending ordinary-chat
            // SelfRemove proposals whose local MLS state was already removed during applyDecline.
            // Persist before clearing trust so a failed save or retry never loses the filter key.
            val kept = if (discarded != null) outbox.filterNot { it.nostrGroupId == discarded } else outbox
            if (kept.size != outbox.size) {
                outboxStore.save(DeviceGroupOutbox(kept))
                outbox = kept
            }
            // Persist empty work record strictly BEFORE clearing trust or discarding group state so
            // failed storage leaves the old state intact and cannot resurrect cleared work on restart.
            workLoadLock.withLock {
                workStore.save(DeviceGroupWork())
                owedHistories.clear()
                keptDeliveries.clear()
                edits.clear()
                attachmentKeys.clear()
                pendingKeyPackageRequests.clear()
                rewindBroadcastPending = false
                broadcastRequestPending = false
                imported.clear()
                workResetGeneration++
                workLoaded = true
                workLoadFailed = false
            }
            discarded?.let { discard(it) }
            saveTrust(DeviceGroupTrust(ownSlot = t.ownSlot, ownRejections = t.ownRejections, firstCheckSlots = t.firstCheckSlots))
            keyPackageStore.save(PrivateKeyPackages())
            founding = null
            unqueuedKeyPackages.clear()
            claims.clear()
            inventory = null
            inventoryClosed = 0
            inventoryExpiresAt = 0
            refreshedAt = null
        }
    }

    private suspend fun discard(nostrGroupId: HexKey) {
        val m = manager
        if (m != null) m.discardDeviceGroup(nostrGroupId) else groupManager.removeGroupState(nostrGroupId)
        epochClaims.clear()
    }

    /** `Removing it from chats`: this account's leaves of gone slots, out of every chat requiring `0x800d`. */
    suspend fun removeGoneDevicesFromChats(): List<OutboundGroupEvent> {
        val m = manager ?: return emptyList()
        val deviceGroupId = trust().trustedNostrGroupId ?: return emptyList()
        val out = ArrayList<OutboundGroupEvent>()
        for (chat in groupManager.activeGroupIds()) {
            if (chat == deviceGroupId) continue
            val group = groupManager.getGroup(chat) ?: continue
            if (!AccountDevicesV1.isRequired(group.view().extensions)) continue
            val gone = leafClaims(chat).filter { it.second is DeviceTagV1.Claim.RemovedSlot }.map { it.first }
            if (gone.isEmpty()) continue
            try {
                out.add(m.removeOwnAccountDevices(chat, gone))
            } catch (e: Exception) {
                Log.w(TAG, "could not remove a gone device's leaves from $chat", e)
            }
        }
        return out
    }

    private suspend fun dropKeyPackagesOfGoneSlots(roster: DeviceRosterV1) {
        val kps = keyPackages()
        val live: (HexKey) -> Boolean = { roster.device(it) != null }
        val kept = kps.copy(issued = kps.issued.filter { live(it.toSlot) }, held = kps.held.filter { live(it.fromSlot) })
        if (kept.issued.size != kps.issued.size || kept.held.size != kps.held.size) keyPackageStore.save(kept)
    }

    // =================================================================================================
    // Device-group app events
    // =================================================================================================

    private suspend fun deviceGroupEvent(
        kind: Int,
        content: String,
        now: Long,
    ): OutboundGroupEvent {
        val m = checkNotNull(manager) { "app events need a MarmotManager" }
        val nostrId = checkNotNull(trust().trustedNostrGroupId)
        val rumor = RumorAssembler.assembleRumor<Event>(signer.pubKey, eventTemplate<Event>(kind = kind, description = content, createdAt = now) {})
        return m.buildGroupMessage(nostrId, rumor)
    }

    /** Whether this device's own leaf in its device group carries a tag that reads as its slot. */
    private suspend fun ownLeafTagged(): Boolean {
        val nostrId = trust().trustedNostrGroupId ?: return false
        val view = groupManager.getGroup(nostrId)?.view() ?: return false
        val leaf = view.leafNode(view.myLeafIndex) ?: return false
        return roster()?.let { DeviceTagV1.read(leaf, it, tagSuite()) } == DeviceTagV1.Claim.Device(ownSlot)
    }

    /**
     * Routes one decrypted app event of the trusted device group. The sending leaf, in the epoch the
     * device holds, must carry a tag that reads as a device in the roster; anything else is dropped.
     */
    suspend fun onAppEvent(
        nostrGroupId: HexKey,
        innerEventJson: String,
        senderLeafIndex: Int,
        epoch: Long,
        now: Long = TimeUtils.now(),
    ) {
        withOutboxNotifyLock {
            if (!isTrustedDeviceGroup(nostrGroupId)) return@withOutboxNotifyLock
            val event = Event.fromJsonOrNull(innerEventJson) ?: return@withOutboxNotifyLock
            val group = groupManager.getGroup(nostrGroupId) ?: return@withOutboxNotifyLock
            val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return@withOutboxNotifyLock
            // The sending leaf as it was in the epoch the message was sent in (`Receiving`): the current
            // tree for the current epoch, the claims recorded while an older epoch was current otherwise.
            // A heartbeat counts only from the epoch the device holds (`Heartbeats`).
            val sender =
                if (epoch == group.epoch) {
                    val leaf = group.view().leafNode(senderLeafIndex) ?: return@withOutboxNotifyLock
                    (DeviceTagV1.read(leaf, roster, tagSuite()) as? DeviceTagV1.Claim.Device)?.slot ?: return@withOutboxNotifyLock
                } else {
                    if (event.kind == MarmotDeviceGroupKinds.HEARTBEAT) return@withOutboxNotifyLock
                    epochClaims[epoch]?.get(senderLeafIndex) ?: return@withOutboxNotifyLock
                }
            if (sender == ownSlot) return@withOutboxNotifyLock
            // A sender the current roster no longer lists as a device is dropped whatever its old tag said.
            if (roster.device(sender) == null) return@withOutboxNotifyLock
            when (event.kind) {
                MarmotDeviceGroupKinds.HEARTBEAT -> {
                    onHeartbeat(sender, roster, event.createdAt, now)
                }

                MarmotDeviceGroupKinds.GAP_FILL_CLAIM -> {
                    onClaim(sender, event, now)
                }

                MarmotDeviceGroupKinds.PRIVATE_KEY_PACKAGE_REQUEST -> {
                    onKeyPackageRequest(sender, event, now)
                }

                MarmotDeviceGroupKinds.PRIVATE_KEY_PACKAGE_HAND_OFF -> {
                    onHandOff(sender, event, now)
                }

                MarmotDeviceGroupKinds.SIBLING_WELCOME -> {
                    onSiblingWelcome(sender, event)
                }

                MarmotDeviceGroupKinds.LINK_CHAT_INVENTORY -> {
                    onInventory(sender, roster, event, now)
                }

                SmallStateMessages.UPDATE_KIND -> {
                    onSmallStateUpdate(event)
                }

                SmallStateMessages.BROADCAST_REQUEST_KIND -> {
                    onBroadcastRequest(now)
                }

                HistoryDelivery.KIND -> {
                    onHistoryDelivery(sender, event, now)
                }

                AccountPqSeedTransfer.KIND -> {
                    onAccountPqSeed(sender, event, roster, now)
                }

                else -> {}
            }
        }
    }

    // ---- heartbeats ----------------------------------------------------------------------------------

    /** A heartbeat to send when the last one is an hour old and this device's leaf is tagged. */
    suspend fun heartbeatDue(now: Long): OutboundGroupEvent? {
        val t = trust()
        if (!t.trustsDeviceGroup || now - t.lastHeartbeatSent < DeviceHeartbeat.INTERVAL_SECS || !ownLeafTagged()) return null
        return deviceGroupEvent(DeviceHeartbeat.KIND, DeviceHeartbeat.CONTENT, now)
    }

    /** A relay accepted the heartbeat sent at [sentAt]. */
    suspend fun heartbeatSent(sentAt: Long) {
        saveTrust(trust().copy(lastHeartbeatSent = sentAt))
    }

    private suspend fun onHeartbeat(
        sender: HexKey,
        roster: DeviceRosterV1,
        createdAt: Long,
        now: Long,
    ) {
        val linkedAt = roster.device(sender)?.linkedAt ?: return
        val seen = minOf(createdAt, now)
        val t = trust()
        val prior = t.activity.firstOrNull { it.slot == sender && it.linkedAt == linkedAt }?.lastActivity ?: 0
        if (seen <= prior) return
        saveTrust(t.copy(activity = t.activity.filterNot { it.slot == sender } + DeviceGroupTrust.Activity(sender, linkedAt, seen)))
    }

    /** A sibling's last activity, for its current roster entry. */
    suspend fun lastActivity(slot: HexKey): Long? {
        val linkedAt = roster()?.device(slot)?.linkedAt ?: return null
        return trust().activity.firstOrNull { it.slot == slot && it.linkedAt == linkedAt }?.lastActivity
    }

    // ---- private KeyPackages -------------------------------------------------------------------------

    private data class PreparedIssuedKeyPackages(
        val updatedStore: PrivateKeyPackages,
        val messages: List<ByteArray>,
        val refs: List<HexKey>,
    )

    /**
     * KeyPackages issued and stored whose hand-off could not be queued, by (sibling, ciphersuite).
     * The next answer hands these over before it issues more, so an outbox store that keeps failing
     * does not use up [MAX_PRIVATE_PER_SIBLING] on KeyPackages the sibling never gets. They stay
     * stored rather than being withdrawn: a save that threw may still have reached the disk.
     */
    private val unqueuedKeyPackages = HashMap<Pair<HexKey, Int>, MutableSet<HexKey>>()

    /**
     * Up to [count] KeyPackages for [toSlot], still to be saved and handed over: the ones in
     * [unqueuedKeyPackages] first, then new ones. Null when the sibling may hold no more.
     */
    private suspend fun prepareIssued(
        toSlot: HexKey,
        count: Int,
        now: Long,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): PreparedIssuedKeyPackages? {
        val m = checkNotNull(manager)
        val kps = keyPackages()
        // The cap is per (sibling, ciphersuite) ("Private KeyPackages").
        val ownKey = ownPqKeyOrNull()
        val room = MAX_PRIVATE_PER_SIBLING - kps.issued.count { it.toSlot == toSlot && now < it.notAfter && it.ciphersuite() == ciphersuite.id && it.carriesKey(ownKey) }
        val reused = reusableKeyPackages(kps, toSlot, ciphersuite.id, ownKey, now).take(count)
        val n = minOf(count - reused.size, room)
        if (reused.isEmpty() && n <= 0) return null
        val issued = ArrayList<PrivateKeyPackages.Issued>()
        val messages = ArrayList<ByteArray>()
        // A sibling's private KeyPackages carry the account's 0x8011 like the public ones.
        val pqIdentity = m.pqKeyPairOrNull()
        for ((old, keyPackage) in reused) {
            issued.add(PrivateKeyPackages.Issued(old.toSlot, old.ref, old.notBefore, old.notAfter, now, old.bundle))
            messages.add(mlsMessage(keyPackage.toTlsBytes()))
        }
        repeat(n) {
            val bundle =
                CurrentProfileGroupFactory.createKeyPackage(signer, false, ciphersuite, m.supportedComponents, false, null, m.supportedCiphersuites, pqIdentity) { key ->
                    ownTagComponents(key)
                }
            check(DeviceTagV1.entryOf(bundle.keyPackage.leafNode) != null) { "a private KeyPackage carries the issuer's tag" }
            val lifetime = checkNotNull(bundle.keyPackage.leafNode.lifetime)
            issued.add(PrivateKeyPackages.Issued(toSlot, bundle.keyPackage.reference().toHexKey(), lifetime.notBefore, lifetime.notAfter, now, KeyPackageBundleCodec.encode(bundle)))
            messages.add(mlsMessage(bundle.keyPackage.toTlsBytes()))
        }
        val refs = issued.map { it.ref }
        val reusedRefs = reused.mapTo(HashSet()) { it.first.ref }
        return PreparedIssuedKeyPackages(kps.copy(issued = kps.issued.filterNot { it.ref in reusedRefs } + issued), messages, refs)
    }

    /** The [unqueuedKeyPackages] for [toSlot] that a sibling would still accept, with their KeyPackages. */
    private suspend fun reusableKeyPackages(
        kps: PrivateKeyPackages,
        toSlot: HexKey,
        ciphersuite: Int,
        ownKey: ByteArray?,
        now: Long,
    ): List<Pair<PrivateKeyPackages.Issued, MlsKeyPackage>> {
        val unqueued = unqueuedKeyPackages[toSlot to ciphersuite] ?: return emptyList()
        val roster = roster() ?: return emptyList()
        return kps.issued
            .filter { it.ref in unqueued && it.toSlot == toSlot && now < it.notAfter && it.carriesKey(ownKey) }
            .map { it to KeyPackageBundleCodec.decode(it.bundle).keyPackage }
            // A sibling drops a whole hand-off over one KeyPackage whose tag no longer reads as ours.
            .filter { (_, keyPackage) -> DeviceTagV1.read(keyPackage.leafNode, roster, tagSuite()) == DeviceTagV1.Claim.Device(ownSlot) }
    }

    /**
     * Stores the KeyPackages of [prepared] and queues [batches], their hand-off to [toSlot]. Stored
     * first, so a durable hand-off always names KeyPackages this device holds.
     */
    private suspend fun storeAndQueueHandOff(
        toSlot: HexKey,
        ciphersuite: Int,
        prepared: PreparedIssuedKeyPackages,
        batches: List<List<ByteArray>>,
        now: Long,
    ) {
        val key = toSlot to ciphersuite
        unqueuedKeyPackages.getOrPut(key) { HashSet() }.addAll(prepared.refs)
        keyPackageStore.save(prepared.updatedStore)
        enqueueOutbox(
            batches.map {
                deviceGroupEvent(PrivateKeyPackageHandOff.KIND, PrivateKeyPackageHandOff(ownSlot, toSlot, it).content(), now)
            },
        )
        forgetUnqueued(key, prepared.refs)
    }

    private fun forgetUnqueued(
        key: Pair<HexKey, Int>,
        refs: List<HexKey>,
    ) {
        val unqueued = unqueuedKeyPackages[key] ?: return
        unqueued.removeAll(refs.toSet())
        if (unqueued.isEmpty()) unqueuedKeyPackages.remove(key)
    }

    private suspend fun issue(
        toSlot: HexKey,
        count: Int,
        now: Long,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): List<ByteArray> {
        val prepared = prepareIssued(toSlot, count, now, ciphersuite) ?: return emptyList()
        keyPackageStore.save(prepared.updatedStore)
        forgetUnqueued(toSlot to ciphersuite.id, prepared.refs)
        return prepared.messages
    }

    private fun mlsMessage(keyPackage: ByteArray): ByteArray =
        TlsWriter()
            .also { MlsMessage(wireFormat = WireFormat.KEY_PACKAGE, payload = keyPackage).encodeTls(it) }
            .toByteArray()

    private suspend fun handOff(
        toSlot: HexKey,
        packages: List<ByteArray>,
        now: Long,
    ): List<OutboundGroupEvent> =
        PrivateKeyPackageHandOff.batches(packages).map {
            deviceGroupEvent(PrivateKeyPackageHandOff.KIND, PrivateKeyPackageHandOff(ownSlot, toSlot, it).content(), now)
        }

    /** Asks [fromSlot] for [want] private KeyPackages (459). */
    suspend fun requestKeyPackages(
        fromSlot: HexKey,
        want: Int,
        now: Long,
    ): OutboundGroupEvent = requestKeyPackages(fromSlot, want, now, MlsCiphersuite.DEFAULT)

    /** Asks [fromSlot] for [want] private KeyPackages of [ciphersuite] (459, version 2 past `0x0001`). */
    suspend fun requestKeyPackages(
        fromSlot: HexKey,
        want: Int,
        now: Long,
        ciphersuite: MlsCiphersuite,
    ): OutboundGroupEvent = deviceGroupEvent(PrivateKeyPackageRequest.KIND, PrivateKeyPackageRequest(ownSlot, fromSlot, want, ciphersuite.id).content(), now)

    /**
     * "Issuing": for each sibling whose stock (handed, unconsumed, before halfway) is below 5, issue
     * enough to bring it to 10 and hand them over. Returns the hand-offs to publish.
     */
    suspend fun topUpSiblings(now: Long): List<OutboundGroupEvent> {
        if (!ownLeafTagged()) return emptyList()
        // Waiting for the linker's seed: issue nothing under a key about to change (MDK mdk#4174).
        if (accountPqSeedHoldUntil(now) != null) return emptyList()
        val roster = roster() ?: return emptyList()
        val made = madeSlots()
        val out = ArrayList<OutboundGroupEvent>()
        val listed = leafCiphersuites()
        val supported = supportedCiphersuites()
        val ownKey = ownPqKeyOrNull()
        // Stock per (sibling, suite), read once: each entry decodes its bundle, and a pass issues to
        // distinct pairs, so no issue below changes another pair's count.
        val stocks =
            keyPackages()
                .issued
                .filter { now < it.halfway && it.carriesKey(ownKey) }
                .groupingBy { it.toSlot to it.ciphersuite() }
                .eachCount()
        for (device in roster.devices) {
            if (device.slot == ownSlot || device.slot !in made) continue
            // Stock per (sibling, ciphersuite): 0x0001 always, every other suite both leaves list.
            val suites = supported.filter { it == MlsCiphersuite.DEFAULT.id || it in listed[device.slot].orEmpty() }
            for (suiteId in suites) {
                val suite = MlsCiphersuite.fromId(suiteId) ?: continue
                // One issued under a key this device no longer holds counts toward no stock: the sibling gets fresh ones.
                val stock = stocks[device.slot to suiteId] ?: 0
                if (stock >= STOCK_LOW) continue
                val packages = issue(device.slot, STOCK_TARGET - stock, now, suite)
                if (packages.isNotEmpty()) out.addAll(handOff(device.slot, packages, now))
            }
        }
        return out
    }

    private suspend fun onKeyPackageRequest(
        sender: HexKey,
        event: Event,
        now: Long,
    ) {
        val request = PrivateKeyPackageRequest.parse(event.content) ?: return
        if (request.to != ownSlot || request.from != sender) return
        // Waiting for the linker's seed: not answered, so the sibling's next request is.
        if (accountPqSeedHoldUntil(now) != null) return
        // What issuing needs is checked before the request counts as answered, so a device that cannot
        // issue yet answers the sibling's next request instead of dropping this one: an untagged own
        // leaf issues nothing (MDK returns there too), and a seed store that cannot answer throws.
        if (!ownLeafTagged()) return
        try {
            checkNotNull(manager).pqKeyPairOrNull()
        } catch (e: AccountPqSeedUnavailableException) {
            Log.w(TAG, "A private KeyPackage request waits for the post-quantum seed store", e)
            return
        }
        val kps = keyPackages()
        if (event.id in kps.answeredRequests) return
        // A suite this device does not run gets no answer: never another suite's KeyPackages.
        val suite = MlsCiphersuite.fromId(request.ciphersuite)?.takeIf { it.id in supportedCiphersuites() }
        if (suite == null) {
            keyPackageStore.save(kps.copy(answeredRequests = (kps.answeredRequests + event.id).takeLast(MAX_ANSWERED)))
            return
        }
        val prepared = prepareIssued(sender, request.want, now, suite)
        if (prepared != null) {
            val batches = PrivateKeyPackageHandOff.batches(prepared.messages)
            // Verify capacity BEFORE persisting KeyPackages or advancing the MLS sender ratchet.
            // When the outbox is full, persist the deferred request in DeviceGroupWork and wait
            // quietly without throwing out of ingest (the inbound PrivateMessage's secret-tree key
            // has already been consumed); the first refresh() or start() after ackOutbox() fulfills it.
            if (!hasOutboxCapacity(batches.size)) {
                deferKeyPackageRequestLocked(sender, event.id, request.want, suite.id, now)
                Log.w(TAG) { "private KeyPackage request from ${sender.take(8)} waits for room in the device-group outbox" }
                return
            }
            storeAndQueueHandOff(sender, suite.id, prepared, batches, now)
            clearSatisfiedPendingKeyPackageRequestLocked(sender, suite.id, request.want)
            keyPackageStore.save(
                prepared.updatedStore.copy(answeredRequests = (prepared.updatedStore.answeredRequests + event.id).takeLast(MAX_ANSWERED)),
            )
        } else {
            keyPackageStore.save(kps.copy(answeredRequests = (kps.answeredRequests + event.id).takeLast(MAX_ANSWERED)))
        }
    }

    private suspend fun onHandOff(
        sender: HexKey,
        event: Event,
        now: Long,
    ) {
        val handOff = PrivateKeyPackageHandOff.parse(event.content) ?: return
        if (handOff.to != ownSlot || handOff.from != sender) return
        val roster = roster() ?: return
        val kps = keyPackages()
        val accepted = ArrayList<PrivateKeyPackages.Held>()
        for (bytes in handOff.keyPackages) {
            val kp =
                try {
                    KeyPackageUtils.decodeKeyPackage(bytes)
                } catch (e: Exception) {
                    return
                }
            val credential = kp.leafNode.credential
            val lifetime = kp.leafNode.lifetime ?: return
            // The whole hand-off is dropped unless every KeyPackage is the account's, live, not
            // last-resort, and tagged as the sender's.
            if (credential !is Credential.Basic || credential.identity.toHexKey() != signer.pubKey) return
            if (kp.isLastResort() || now >= lifetime.notAfter || now < lifetime.notBefore) return
            if (DeviceTagV1.read(kp.leafNode, roster, tagSuite()) != DeviceTagV1.Claim.Device(sender)) return
            val ref = kp.reference().toHexKey()
            if (kps.used.any { it.ref == ref } || kps.held.any { it.ref == ref }) continue
            accepted.add(PrivateKeyPackages.Held(sender, ref, lifetime.notBefore, lifetime.notAfter, bytes))
        }
        if (accepted.isNotEmpty()) keyPackageStore.save(kps.copy(held = kps.held + accepted))
    }

    /** How many usable private KeyPackages this device holds from [slot]; of [ciphersuite] only, when given. */
    suspend fun heldFrom(
        slot: HexKey,
        now: Long,
        ciphersuite: Int? = null,
    ): Int = keyPackages().held.count { it.fromSlot == slot && now < it.notAfter && (ciphersuite == null || it.ciphersuite() == ciphersuite) }

    private suspend fun takeHeld(
        slot: HexKey,
        now: Long,
        ciphersuite: Int = MlsCiphersuite.DEFAULT.id,
    ): PrivateKeyPackages.Held? {
        val kps = keyPackages()
        // Only the chat's own suite: never a public KeyPackage or another suite's ("Sibling Welcomes").
        val pick = kps.held.filter { it.fromSlot == slot && now < it.notAfter && it.ciphersuite() == ciphersuite }.minByOrNull { it.notAfter } ?: return null
        keyPackageStore.save(kps.copy(held = kps.held.filterNot { it.ref == pick.ref }, used = kps.used.filter { now < it.notAfter } + PrivateKeyPackages.Ref(pick.ref, pick.notAfter)))
        return pick
    }

    // ---- sibling Welcomes ----------------------------------------------------------------------------

    /** Siblings a chat may include: listed `active`/`inactive`, with a tag key, not this device. */
    private suspend fun eligibleSiblings(requireAddToAll: Boolean): List<DeviceEntryV1> {
        val roster = roster() ?: return emptyList()
        val t = trust()
        val made = madeSlots()
        return roster.devices.filter { d ->
            d.slot != ownSlot &&
                d.slot in made &&
                (d.status == DeviceStatusV1.ACTIVE || d.status == DeviceStatusV1.INACTIVE) &&
                (!requireAddToAll || d.addToAllChats) &&
                t.approvals.none { it.slot == d.slot && it.outcome != DeviceGroupTrust.Outcome.MADE }
        }
    }

    /** What [createChat] and [addSiblingToChat] did. */
    class SiblingAdd(
        val result: MarmotManager.SiblingAddResult,
        /** The sibling Welcomes to publish in the device group. */
        val deviceGroupEvents: List<OutboundGroupEvent>,
        /** Siblings left out for lack of a private KeyPackage: ask them ([requestKeyPackages]). */
        val missing: List<HexKey>,
        /** The chat's ciphersuite: what to ask [missing] for. */
        val ciphersuite: Int = MlsCiphersuite.DEFAULT.id,
    ) {
        /** The shape before [ciphersuite], kept so code compiled against it still links. */
        @Deprecated("Use the constructor with ciphersuite. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
        constructor(result: MarmotManager.SiblingAddResult, deviceGroupEvents: List<OutboundGroupEvent>, missing: List<HexKey>) :
            this(result, deviceGroupEvents, missing, MlsCiphersuite.DEFAULT.id)
    }

    /**
     * `Creating a chat`: a chat whose founding Add holds [invites] (other accounts' published
     * KeyPackages) and each linked sibling with a private KeyPackage it handed this device. A sibling
     * without one is omitted. Each included sibling gets a sibling Welcome in the device group.
     */
    suspend fun createChat(
        nostrGroupId: HexKey,
        chatRelays: List<String>,
        profile: GroupProfileV1?,
        invites: List<MarmotManager.MemberInvite>,
        now: Long,
    ): SiblingAdd = createChat(nostrGroupId, chatRelays, profile, invites, now, MlsCiphersuite.DEFAULT)

    /**
     * [createChat] on [ciphersuite], which every invitee's KeyPackage must be of. A suite some sibling
     * leaf does not list falls back to `0x0001` ([chatCiphersuites]): then the invitees must have
     * `0x0001` KeyPackages instead.
     */
    suspend fun createChat(
        nostrGroupId: HexKey,
        chatRelays: List<String>,
        profile: GroupProfileV1?,
        invites: List<MarmotManager.MemberInvite>,
        now: Long,
        ciphersuite: MlsCiphersuite,
    ): SiblingAdd {
        val m = checkNotNull(manager)
        val suite = if (ciphersuite.id in chatCiphersuites()) ciphersuite else MlsCiphersuite.DEFAULT
        // Checked before the group exists: an invite the Add would refuse must not leave a local group
        // behind, nor a chat silently founded on a suite other than the one its invitees were picked for.
        for (invite in invites) {
            val inviteSuite = runCatching { KeyPackageUtils.decodeKeyPackage(invite.keyPackageBytes).cipherSuite }.getOrNull()
            require(inviteSuite == suite.id) {
                if (suite.id != ciphersuite.id) {
                    "a linked device does not run ${ciphersuite.code}, so the chat would be ${suite.code}, and ${invite.memberPubKey.take(8)}'s KeyPackage is not"
                } else {
                    "${invite.memberPubKey.take(8)}'s KeyPackage is not ${suite.code}"
                }
            }
        }
        m.createCurrentProfileGroup(nostrGroupId, chatRelays, profile, ciphersuite = suite)
        val included = ArrayList<Pair<HexKey, PrivateKeyPackages.Held>>()
        val missing = ArrayList<HexKey>()
        if (ownLeafTagged()) {
            for (sibling in eligibleSiblings(requireAddToAll = false)) {
                val held = takeHeld(sibling.slot, now, suite.id)
                if (held == null) missing.add(sibling.slot) else included.add(sibling.slot to held)
            }
        }
        // A chat with nobody picked and no sibling KeyPackage held is a group of one: nothing to commit.
        if (invites.isEmpty() && included.isEmpty()) {
            return SiblingAdd(MarmotManager.SiblingAddResult(null, emptyList(), null), emptyList(), missing, suite.id)
        }
        val normalized = m.groupRelays(nostrGroupId)
        val result = m.addWithSiblings(nostrGroupId, invites, included.map { it.second.keyPackage }, normalized)
        val events = siblingWelcomes(nostrGroupId, result.siblingWelcome, included, chatRelays, now)
        return SiblingAdd(result, events, missing, suite.id)
    }

    /**
     * Adds [slot] to [nostrGroupId] with one of its private KeyPackages (the approver's post-link Add, or
     * a gap fill), unless a leaf already reads as it. Null when it cannot now.
     */
    suspend fun addSiblingToChat(
        nostrGroupId: HexKey,
        slot: HexKey,
        now: Long,
    ): SiblingAdd? {
        val m = checkNotNull(manager)
        val (resetGenBeforeAdd, trustedBeforeAdd) = lock.withLock { workResetGeneration to trust().trustedNostrGroupId }
        if (!ownLeafTagged()) return null
        val group = groupManager.getGroup(nostrGroupId) ?: return null
        if (!AccountDevicesV1.isRequired(group.view().extensions)) return null
        if (leafClaims(nostrGroupId).any { it.second == DeviceTagV1.Claim.Device(slot) }) return null
        // A winning decline for this copy's admission holds every automatic sibling Add from it.
        if (declined(group.groupId.toHexKey())) return null
        val held = takeHeld(slot, now, group.cipherSuite.id) ?: return SiblingAdd(MarmotManager.SiblingAddResult(null, emptyList(), null), emptyList(), listOf(slot), group.cipherSuite.id)
        val relayUrls = AppDataDictionary.fromExtensionsOrEmpty(group.view().extensions)[NostrRoutingV1.COMPONENT_ID]?.let { NostrRoutingV1.decode(it).relays }.orEmpty()
        val result = m.addWithSiblings(nostrGroupId, emptyList(), listOf(held.keyPackage), m.groupRelays(nostrGroupId))
        val stillSameDeviceGroup = lock.withLock { workResetGeneration == resetGenBeforeAdd && trust().trustedNostrGroupId == trustedBeforeAdd }
        if (!stillSameDeviceGroup) return null
        // The Commit's publication succeeded: this device owes the sibling the chat's history.
        if (result.siblingWelcome != null) {
            owe(nostrGroupId, slot, now, expectedGeneration = resetGenBeforeAdd, expectedDeviceGroupId = trustedBeforeAdd)
        }
        return SiblingAdd(result, siblingWelcomes(nostrGroupId, result.siblingWelcome, listOf(slot to held), relayUrls, now), emptyList(), group.cipherSuite.id)
    }

    /**
     * `Adding the new device to chats`: once a link this device approved is made, and while the new
     * device is active with "add to all my chats" on, add it to every chat this device is in that can
     * take a same-account Add. Chats it cannot take now (no private KeyPackage yet) are left for a later
     * pass or a sibling's gap fill.
     */
    suspend fun addNewDeviceToChats(
        slot: HexKey,
        now: Long,
    ): List<SiblingAdd> {
        val t = trust()
        if (t.approvals.none { it.slot == slot && it.outcome == DeviceGroupTrust.Outcome.MADE }) return emptyList()
        val entry = roster()?.device(slot) ?: return emptyList()
        if (entry.status != DeviceStatusV1.ACTIVE || !entry.addToAllChats) return emptyList()
        val deviceGroupId = t.trustedNostrGroupId
        return groupManager.activeGroupIds().filter { it != deviceGroupId }.mapNotNull { chat -> addSiblingToChat(chat, slot, now)?.takeIf { it.missing.isEmpty() } }
    }

    private suspend fun siblingWelcomes(
        chat: HexKey,
        welcome: ByteArray?,
        included: List<Pair<HexKey, PrivateKeyPackages.Held>>,
        chatRelays: List<String>,
        now: Long,
    ): List<OutboundGroupEvent> {
        if (welcome == null || included.isEmpty()) return emptyList()
        // The copy's original generation travels with the Add (version 2); a copy with none, which this
        // client's user joined, is forwarded as confirmed (version 3, `device-group.md` "Choosing the version").
        val generation =
            groupManager
                .getGroup(chat)
                ?.groupId
                ?.toHexKey()
                ?.let { sync().generations[it] }
        val confirmed = generation == null
        val version = SiblingWelcome.choose(generation, null, confirmed)
        val relays = chatRelays.distinct().take(SiblingWelcome.MAX_RELAYS)
        val repairs = ArrayList<PrivateKeyPackages.Repair>()
        val events =
            included.map { (slot, held) ->
                val content = SiblingWelcome(version, ownSlot, slot, generation, null, confirmed, held.ref, welcome, relays).content()
                repairs.add(PrivateKeyPackages.Repair(slot, chat, held.ref, held.notAfter, now, content))
                deviceGroupEvent(SiblingWelcome.KIND, content, now)
            }
        val kps = keyPackages()
        keyPackageStore.save(kps.copy(repairs = kps.repairs.filter { now < it.notAfter } + repairs))
        return events
    }

    /**
     * `Resending a published sibling Welcome`: a retained Welcome is due again once its target's last
     * activity is at least 600 s after the carrier went out; it is sent again in a fresh carrier unless
     * the chat's tree shows the target's leaf has advanced past its KeyPackage (an Update or a Commit),
     * which completes repair. Returns the carriers to publish.
     */
    suspend fun siblingWelcomeRepairs(now: Long): List<OutboundGroupEvent> {
        if (!ownLeafTagged()) return emptyList()
        val roster = roster() ?: return emptyList()
        val kps = keyPackages()
        val kept = ArrayList<PrivateKeyPackages.Repair>()
        val out = ArrayList<OutboundGroupEvent>()
        for (r in kps.repairs) {
            if (now >= r.notAfter) continue
            val target = roster.device(r.toSlot)
            if (target == null || target.status == DeviceStatusV1.LEAVING || target.status == DeviceStatusV1.MOVED) continue
            val leaf =
                groupManager.getGroup(r.chat)?.view()?.let { v ->
                    (0 until v.leafCount).mapNotNull { v.leafNode(it) }.firstOrNull { DeviceTagV1.read(it, roster, tagSuite()) == DeviceTagV1.Claim.Device(r.toSlot) }
                }
            if (leaf != null && leaf.leafNodeSource != LeafNodeSource.KEY_PACKAGE) continue
            val activity = lastActivity(r.toSlot)
            if (activity == null || activity < r.publishedAt + REPAIR_AFTER_SECS || now <= r.publishedAt) {
                kept.add(r)
                continue
            }
            out.add(deviceGroupEvent(SiblingWelcome.KIND, r.content, now))
            kept.add(r.copy(publishedAt = now))
        }
        keyPackageStore.save(keyPackages().copy(repairs = kept))
        return out
    }

    /**
     * `Producing tags`: once this device can tag, a self-update in each chat where its own leaf carries
     * no tag reading as its slot, so its siblings can tell its leaf apart. Returns the Commits, already
     * published. The caller spreads these out over time (the spec's delay for stale leaves).
     */
    suspend fun retagOwnLeaves(): List<OutboundGroupEvent> {
        val m = manager ?: return emptyList()
        if (!ownLeafTagged()) return emptyList()
        val deviceGroupId = trust().trustedNostrGroupId
        val roster = roster() ?: return emptyList()
        val out = ArrayList<OutboundGroupEvent>()
        for (chat in groupManager.activeGroupIds()) {
            if (chat == deviceGroupId) continue
            val group = groupManager.getGroup(chat) ?: continue
            if (!group.isLocalMember()) continue
            val view = group.view()
            val leaf = view.leafNode(view.myLeafIndex) ?: continue
            if (DeviceTagV1.read(leaf, roster, tagSuite()) == DeviceTagV1.Claim.Device(ownSlot)) continue
            val tag = ownTagComponents(leaf.signatureKey).singleOrNull() ?: continue
            val caps = view.leafCapabilities(view.myLeafIndex) ?: continue
            val dictionary = AppDataDictionary.fromExtensionsOrEmpty(leaf.extensions).with(tag.componentId, tag.data)
            val extensions = leaf.extensions.filterNot { it.extensionType == AppDataDictionary.EXTENSION_TYPE } + dictionary.toExtension()
            try {
                val staged =
                    groupManager.stageOwn(chat) { clone ->
                        clone.advertiseInNextCommit(caps, extensions)
                        clone.commit()
                    }
                m.publishDeviceGroupCommit(chat, staged)?.let { out.add(it) }
            } catch (e: Exception) {
                Log.w(TAG, "could not retag this device's leaf in $chat", e)
            }
        }
        return out
    }

    /**
     * `Marking and removing inactive devices`, simplified to the clock this device keeps: a sibling
     * whose last activity (or `linked_at`, before any) is 30 days old is set `inactive`; one still
     * `inactive` at 90 days with "keep while inactive" off is removed with the ordinary removal Commit
     * (no decision kept, its slot not deleted). This device sets its own entry back to `active` once
     * its leaf is tagged and it has sent a heartbeat. Null when nothing is due.
     */
    suspend fun stageInactivity(now: Long): Staged? =
        lock.withLock {
            val roster = roster() ?: return@withLock null
            val t = trust()
            roster.device(ownSlot)?.let { own ->
                if (own.status == DeviceStatusV1.INACTIVE && t.lastHeartbeatSent > 0 && ownLeafTagged()) {
                    return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(own.copy(status = DeviceStatusV1.ACTIVE))))
                }
            }
            val made = madeSlots()
            for (d in roster.devices) {
                if (d.slot == ownSlot || d.slot !in made) continue
                val since = maxOf(d.linkedAt, lastActivity(d.slot) ?: 0)
                if (d.status == DeviceStatusV1.ACTIVE && now - since >= INACTIVE_AFTER_SECS) {
                    return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetDevice(d.copy(status = DeviceStatusV1.INACTIVE))))
                }
                if (d.status == DeviceStatusV1.INACTIVE && !d.keepWhileInactive && now - since >= REMOVE_INACTIVE_AFTER_SECS) {
                    val nostrId = checkNotNull(t.trustedNostrGroupId)
                    val leaf = deviceGroup()?.view()?.let { leafOfKey(it, d.tagSignatureKey) } ?: leafClaims(nostrId).firstOrNull { it.second == DeviceTagV1.Claim.Device(d.slot) }?.first
                    return@withLock stageRosterUpdate(listOfNotNull(leaf), listOf(RosterOperationV1.RemoveDevice(d.slot), RosterOperationV1.SetRejectedSlot(RejectedSlotV1(d.slot, RejectionReasonV1.REMOVED, now, d.tagSignatureKey))))
                }
            }
            return@withLock null
        }

    private suspend fun onSiblingWelcome(
        sender: HexKey,
        event: Event,
    ) {
        val m = manager ?: return
        val sw = SiblingWelcome.parse(event.content) ?: return
        if (sw.to != ownSlot || sw.from != sender) return
        val kps = keyPackages()
        val issued = kps.issued.firstOrNull { it.ref == sw.keyPackageRef && it.toSlot == sender } ?: return
        val bundle = KeyPackageBundleCodec.decode(issued.bundle)
        when (val result = m.joinSiblingWelcome(sw.welcome, bundle)) {
            is WelcomeResult.Joined -> {
                keyPackageStore.save(keyPackages().let { it.copy(issued = it.issued.filterNot { i -> i.ref == issued.ref }) })
                // The sibling's original generation, never one derived from this later Add.
                sw.invitationGeneration?.let { onChatAdmittedLocked(result.nostrGroupId, inheritedGeneration = it, founded = false) }
            }

            else -> {
                Log.w(TAG) { "sibling Welcome from ${sender.take(8)} did not join: $result" }
            }
        }
    }

    // ---- account sync (account-sync.md) ----------------------------------------------------------------

    private suspend fun sync(): AccountSyncState = syncStore.load() ?: AccountSyncState()

    /** This account's small state: every winning item and each local copy's invitation generation. */
    suspend fun smallState(): AccountSyncState = sync()

    private fun nostrIdOf(mlsGroupId: HexKey): HexKey? = groupManager.activeGroupIds().firstOrNull { groupManager.getGroup(it)?.groupId?.toHexKey() == mlsGroupId }

    private suspend fun declined(mlsGroupId: HexKey): Boolean {
        val s = sync()
        val gen = s.generations[mlsGroupId] ?: return false
        return (s.held("$mlsGroupId/invite/$gen") as? SmallStateItem.Invite)?.accept == false
    }

    /**
     * Records the invitation generation of a newly admitted copy (`Invitation decisions`): derived from
     * its post-admission GroupContext, or [inheritedGeneration] from a sibling Welcome. A copy this
     * device founded holds an implicit acceptance at version 1 unless a decision is already held. A
     * decline already held for the generation is applied at once. `MarmotManager` calls this for every
     * join and founding; a client without a device group keeps the generations too, for later.
     */
    suspend fun onChatAdmitted(
        nostrGroupId: HexKey,
        inheritedGeneration: HexKey? = null,
        founded: Boolean,
    ) = withOutboxNotifyLock {
        onChatAdmittedLocked(nostrGroupId, inheritedGeneration, founded)
    }

    private suspend fun onChatAdmittedLocked(
        nostrGroupId: HexKey,
        inheritedGeneration: HexKey? = null,
        founded: Boolean,
    ) {
        if (cached == null) startLocked()
        if (nostrGroupId == trust().trustedNostrGroupId) return
        val group = groupManager.getGroup(nostrGroupId) ?: return
        val mlsId = group.groupId.toHexKey()
        if (mlsId.length !in 2..512) return
        val gen = inheritedGeneration ?: InvitationGeneration.compute(signer.pubKey.hexToByteArray(), group.saveState().groupContext.toTlsBytes()).toHexKey()
        var s = sync().let { it.copy(generations = it.generations + (mlsId to gen)) }
        if (founded && s.held("$mlsId/invite/$gen") == null) s = s.merge(SmallStateItem.Invite(mlsId, gen, accept = true, version = 1)).first
        syncStore.save(s)
        if (declined(mlsId)) applyDecline(nostrGroupId)
    }

    /**
     * `Leaving`: before this device's user leaves a chat, record a decline for its copy's generation as
     * a local change (one version above the held one). Returns the updates to publish in the device
     * group; the caller then leaves the chat as usual (`MarmotManager.leave`). A copy with no generation,
     * or a device that trusts no device group, records nothing.
     */
    suspend fun recordLeave(
        nostrGroupId: HexKey,
        now: Long,
    ): List<OutboundGroupEvent> {
        val group = groupManager.getGroup(nostrGroupId) ?: return emptyList()
        val mlsId = group.groupId.toHexKey()
        val s = sync()
        val gen = s.generations[mlsId] ?: return emptyList()
        val held = s.held("$mlsId/invite/$gen") as? SmallStateItem.Invite
        val version = (held?.version ?: 0) + 1
        if (version > SmallStateItem.MAX_NUMBER) return emptyList()
        val item = SmallStateItem.Invite(mlsId, gen, accept = false, version = version)
        syncStore.save(s.merge(item).first)
        return sendItems(listOf(item), now)
    }

    /** A user change of `pin`, `mute` or `archive` ([value]: `true`, `false` or a mute time). */
    suspend fun changeSetting(
        nostrGroupId: HexKey,
        name: String,
        value: String,
        now: Long,
    ): List<OutboundGroupEvent> {
        require(name == "pin" || name == "mute" || name == "archive")
        val mlsId = checkNotNull(groupManager.getGroup(nostrGroupId)).groupId.toHexKey()
        val s = sync()
        val held = s.held("$mlsId/$name") as? SmallStateItem.Versioned
        val item = SmallStateItem.Versioned(mlsId, name, value, (held?.version ?: 0) + 1, RandomInstance.bytes(16).toHexKey())
        syncStore.save(s.merge(item).first)
        return sendItems(listOf(item), now)
    }

    /** The user read up to the message sent in [epoch] at [createdAt] with [eventId]; positions only move forward. */
    suspend fun markRead(
        nostrGroupId: HexKey,
        epoch: Long,
        createdAt: Long,
        eventId: HexKey,
        now: Long,
    ): List<OutboundGroupEvent> {
        val mlsId = checkNotNull(groupManager.getGroup(nostrGroupId)).groupId.toHexKey()
        val item = SmallStateItem.Read(mlsId, epoch, createdAt, eventId)
        val (next, won) = sync().merge(item)
        if (!won) return emptyList()
        syncStore.save(next)
        return sendItems(listOf(item), now)
    }

    private suspend fun sendItems(
        items: List<SmallStateItem>,
        now: Long,
    ): List<OutboundGroupEvent> {
        if (!trust().trustsDeviceGroup || items.isEmpty()) return emptyList()
        return SmallStateMessages.updates(items).map { deviceGroupEvent(SmallStateMessages.UPDATE_KIND, it, now) }
    }

    /**
     * `Broadcasts`: every item this device holds, when it starts ([start] = true: plus a broadcast
     * request) or once 24 hours have passed since its last broadcast. Returns the events to publish.
     */
    suspend fun broadcastDue(
        now: Long,
        start: Boolean = false,
    ): List<OutboundGroupEvent> = broadcastDueInternal(now = now, start = start, persistToOutbox = false)

    private suspend fun broadcastDueInternal(
        now: Long,
        start: Boolean,
        persistToOutbox: Boolean,
    ): List<OutboundGroupEvent> {
        if (!trust().trustsDeviceGroup) return emptyList()
        val s = sync()
        if (!start && now - s.lastBroadcast < BROADCAST_INTERVAL_SECS) return emptyList()
        val updatePayloads = SmallStateMessages.updates(s.items)
        val needed = updatePayloads.size + (if (start) 1 else 0)
        if (persistToOutbox) requireOutboxCapacity(needed)
        val out = ArrayList(updatePayloads.map { deviceGroupEvent(SmallStateMessages.UPDATE_KIND, it, now) })
        if (start) out.add(deviceGroupEvent(SmallStateMessages.BROADCAST_REQUEST_KIND, SmallStateMessages.BROADCAST_REQUEST, now))
        if (persistToOutbox && out.isNotEmpty()) enqueueOutbox(out)
        syncStore.save(s.copy(lastBroadcast = now))
        return out
    }

    /**
     * Convergence rewound the device group onto another branch: an update this device encrypted on the
     * withdrawn branch may never reach a sibling, and branch selection parks it rather than withdrawing it.
     * Every item, invitation answers included, is owed again and queued on the device-group outbox
     * ([peekOutbox] / [ackOutbox], or legacy [drainOutbox]); receivers merge by version, so an update
     * that does arrive later costs only a duplicate (MDK 0.19.0, mdk#3594).
     */
    suspend fun onDeviceGroupRewound(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ) {
        withOutboxNotifyLock {
            if (!isTrustedDeviceGroup(nostrGroupId)) return@withOutboxNotifyLock
            val items = sync().items
            if (items.isEmpty()) return@withOutboxNotifyLock
            val needed = SmallStateMessages.updates(items).size
            if (!hasOutboxCapacity(needed)) {
                deferSmallStateBroadcastLocked(rewind = true, broadcastRequest = false)
                Log.w(TAG) { "rewound device-group small-state broadcast waits for room in the device-group outbox" }
                return@withOutboxNotifyLock
            }
            enqueueOutbox(sendItems(items, now))
            val answeredRequest = broadcastRequestPending
            if (rewindBroadcastPending || broadcastRequestPending) {
                rewindBroadcastPending = false
                broadcastRequestPending = false
                if (workLoaded) saveWork()
            }
            if (answeredRequest) {
                markBroadcastRequestAnswered(now)
            }
        }
    }

    private suspend fun onBroadcastRequest(now: Long) {
        val s = sync()
        // At most one answering broadcast an hour.
        if (now - s.lastRequestAnswered < REQUEST_ANSWER_INTERVAL_SECS) return
        if (!trust().trustsDeviceGroup || s.items.isEmpty()) {
            syncStore.save(s.copy(lastRequestAnswered = now, lastBroadcast = now))
            return
        }
        val needed = SmallStateMessages.updates(s.items).size
        if (!hasOutboxCapacity(needed)) {
            deferSmallStateBroadcastLocked(rewind = false, broadcastRequest = true)
            Log.w(TAG) { "broadcast request answer waits for room in the device-group outbox" }
            return
        }
        val events = sendItems(s.items, now)
        if (events.isNotEmpty()) enqueueOutbox(events)
        markBroadcastRequestAnswered(now)
        if (rewindBroadcastPending || broadcastRequestPending) {
            rewindBroadcastPending = false
            broadcastRequestPending = false
            if (workLoaded) saveWork()
        }
    }

    /**
     * Records that a sibling's broadcast request was answered at [now]. Reads the state again: a
     * user's change ([changeSetting], [markRead], …) does not take [lock], so one made while the
     * broadcast was encrypted and queued would be undone by saving the copy read before it.
     */
    private suspend fun markBroadcastRequestAnswered(now: Long) {
        val s = sync()
        syncStore.save(s.copy(lastRequestAnswered = maxOf(now, s.lastRequestAnswered), lastBroadcast = maxOf(now, s.lastBroadcast)))
    }

    private suspend fun deferKeyPackageRequestLocked(
        sender: HexKey,
        requestEventId: HexKey,
        want: Int,
        ciphersuite: Int,
        requestedAt: Long,
    ) {
        check(loadWork()) { "cannot durably defer private KeyPackage request while device-group work store is unreadable" }
        val previous = pendingKeyPackageRequests.toList()
        roster()?.let { currentRoster ->
            pendingKeyPackageRequests.removeAll { currentRoster.device(it.senderSlot) == null }
        }
        val idx = pendingKeyPackageRequests.indexOfFirst { it.senderSlot == sender && it.ciphersuite == ciphersuite }
        if (idx >= 0) {
            val existing = pendingKeyPackageRequests[idx]
            pendingKeyPackageRequests[idx] =
                existing.copy(
                    requestEventId = requestEventId,
                    want = maxOf(existing.want, want),
                    requestedAt = maxOf(existing.requestedAt, requestedAt),
                )
        } else {
            if (pendingKeyPackageRequests.size >= DeviceGroupWork.MAX_PENDING_KEY_PACKAGE_REQUESTS) {
                pendingKeyPackageRequests.clear()
                pendingKeyPackageRequests.addAll(previous)
                error("Deferred private KeyPackage request capacity exceeded (max=${DeviceGroupWork.MAX_PENDING_KEY_PACKAGE_REQUESTS})")
            }
            pendingKeyPackageRequests.add(
                DeviceGroupWork.PendingKeyPackageRequest(
                    senderSlot = sender,
                    requestEventId = requestEventId,
                    want = want,
                    ciphersuite = ciphersuite,
                    requestedAt = requestedAt,
                ),
            )
        }
        try {
            saveWorkStrict()
        } catch (e: Throwable) {
            pendingKeyPackageRequests.clear()
            pendingKeyPackageRequests.addAll(previous)
            throw e
        }
    }

    private suspend fun clearSatisfiedPendingKeyPackageRequestLocked(
        sender: HexKey,
        ciphersuite: Int,
        answeredWant: Int,
    ) {
        val idx = pendingKeyPackageRequests.indexOfFirst { it.senderSlot == sender && it.ciphersuite == ciphersuite }
        if (idx < 0) return
        val existing = pendingKeyPackageRequests[idx]
        if (existing.want <= answeredWant) {
            pendingKeyPackageRequests.removeAt(idx)
        } else {
            pendingKeyPackageRequests[idx] = existing.copy(want = existing.want - answeredWant)
        }
        if (workLoaded) saveWork()
    }

    private suspend fun deferSmallStateBroadcastLocked(
        rewind: Boolean,
        broadcastRequest: Boolean,
    ) {
        check(loadWork()) { "cannot durably defer small-state broadcast while device-group work store is unreadable" }
        val prevRewind = rewindBroadcastPending
        val prevBroadcastRequest = broadcastRequestPending
        var changed = false
        if (rewind && !rewindBroadcastPending) {
            rewindBroadcastPending = true
            changed = true
        }
        if (broadcastRequest && !broadcastRequestPending) {
            broadcastRequestPending = true
            changed = true
        }
        if (!changed) return
        try {
            saveWorkStrict()
        } catch (e: Throwable) {
            rewindBroadcastPending = prevRewind
            broadcastRequestPending = prevBroadcastRequest
            throw e
        }
    }

    private suspend fun reconcilePendingOutboxWork(now: Long) {
        if (pendingKeyPackageRequests.isEmpty() && !rewindBroadcastPending && !broadcastRequestPending) return
        if (!workLoaded) loadWork()
        if (!trust().trustsDeviceGroup) {
            val hadAny = pendingKeyPackageRequests.isNotEmpty() || rewindBroadcastPending || broadcastRequestPending
            pendingKeyPackageRequests.clear()
            rewindBroadcastPending = false
            broadcastRequestPending = false
            if (hadAny && workLoaded) saveWork()
            return
        }
        if (manager == null) return
        // The room goes to a move that waits for it: the move drops this work with the group it is for.
        if (moveWaitsForRoom) return

        // 1. Reconcile deferred small-state broadcast (from a rewind and/or sibling broadcast request).
        if (rewindBroadcastPending || broadcastRequestPending) {
            try {
                val s = sync()
                if (s.items.isEmpty()) {
                    if (broadcastRequestPending) {
                        markBroadcastRequestAnswered(now)
                    }
                    rewindBroadcastPending = false
                    broadcastRequestPending = false
                    if (workLoaded) saveWork()
                } else {
                    val needed = SmallStateMessages.updates(s.items).size
                    if (hasOutboxCapacity(needed)) {
                        val events = sendItems(s.items, now)
                        if (events.isNotEmpty()) enqueueOutbox(events)
                        val answeredRequest = broadcastRequestPending
                        rewindBroadcastPending = false
                        broadcastRequestPending = false
                        if (workLoaded) saveWork()
                        if (answeredRequest) {
                            markBroadcastRequestAnswered(now)
                        }
                    }
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not fulfill deferred small-state broadcast yet", e)
            }
        }

        // 2. Reconcile deferred private KeyPackage requests once room opens in the outbox.
        if (pendingKeyPackageRequests.isEmpty()) return
        val roster = roster() ?: return
        var workChanged = pendingKeyPackageRequests.removeAll { roster.device(it.senderSlot) == null }
        if (pendingKeyPackageRequests.isEmpty()) {
            if (workChanged && workLoaded) saveWork()
            return
        }
        if (!ownLeafTagged()) {
            if (workChanged && workLoaded) saveWork()
            return
        }
        val canCheckCapacity =
            try {
                hasOutboxCapacity(1)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not check outbox capacity for deferred KeyPackage requests", e)
                false
            }
        if (!canCheckCapacity) {
            if (workChanged && workLoaded) saveWork()
            return
        }
        try {
            checkNotNull(manager).pqKeyPairOrNull()
        } catch (e: AccountPqSeedUnavailableException) {
            if (workChanged && workLoaded) saveWork()
            return
        }
        handOffsNeeded.keys.retainAll(pendingKeyPackageRequests.toSet())
        for (req in pendingKeyPackageRequests.toList()) {
            val effectiveNow = maxOf(now, req.requestedAt)
            if (accountPqSeedHoldUntil(effectiveNow) != null) continue
            try {
                // Making KeyPackages is the expensive part: not again until what they need fits.
                if (!hasOutboxCapacity(handOffsNeeded[req] ?: 1)) continue
                val kps = keyPackages()
                if (req.requestEventId in kps.answeredRequests) {
                    if (pendingKeyPackageRequests.remove(req)) workChanged = true
                    continue
                }
                val suite = MlsCiphersuite.fromId(req.ciphersuite)?.takeIf { it.id in supportedCiphersuites() }
                if (suite == null) {
                    keyPackageStore.save(kps.copy(answeredRequests = (kps.answeredRequests + req.requestEventId).takeLast(MAX_ANSWERED)))
                    if (pendingKeyPackageRequests.remove(req)) workChanged = true
                    continue
                }
                val prepared = prepareIssued(req.senderSlot, req.want, effectiveNow, suite)
                if (prepared == null) {
                    keyPackageStore.save(kps.copy(answeredRequests = (kps.answeredRequests + req.requestEventId).takeLast(MAX_ANSWERED)))
                    if (pendingKeyPackageRequests.remove(req)) workChanged = true
                    continue
                }
                val batches = PrivateKeyPackageHandOff.batches(prepared.messages)
                if (!hasOutboxCapacity(batches.size)) {
                    handOffsNeeded[req] = batches.size
                    continue
                }
                storeAndQueueHandOff(req.senderSlot, suite.id, prepared, batches, effectiveNow)
                pendingKeyPackageRequests.remove(req)
                workChanged = false
                try {
                    keyPackageStore.save(
                        prepared.updatedStore.copy(answeredRequests = (prepared.updatedStore.answeredRequests + req.requestEventId).takeLast(MAX_ANSWERED)),
                    )
                } finally {
                    if (workLoaded) saveWork()
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not fulfill deferred private KeyPackage request from ${req.senderSlot.take(8)} yet", e)
            }
        }
        if (workChanged && workLoaded) saveWork()
    }

    private suspend fun onSmallStateUpdate(event: Event) {
        val items = SmallStateMessages.parse(event.content) ?: return
        var s = sync()
        val declines = ArrayList<SmallStateItem.Invite>()
        for (item in items) {
            val (next, won) = s.merge(item)
            s = next
            if (won && item is SmallStateItem.Invite && !item.accept) declines.add(item)
        }
        syncStore.save(s)
        // `Applying`: a winning decline requests Leave for the local copy of exactly that generation.
        for (d in declines) {
            if (s.generations[d.chat] != d.generation) continue
            nostrIdOf(d.chat)?.let { applyDecline(it) }
        }
    }

    private suspend fun reconcilePendingDeclines() {
        if (manager == null) return
        val s = sync()
        for ((mlsId, gen) in s.generations) {
            if ((s.held("$mlsId/invite/$gen") as? SmallStateItem.Invite)?.accept == false) {
                nostrIdOf(mlsId)?.let { applyDecline(it) }
            }
        }
    }

    private suspend fun applyDecline(nostrGroupId: HexKey) {
        val m = manager ?: return
        if (!groupManager.isMember(nostrGroupId)) return
        try {
            requireOutboxCapacity(1)
            m.leaveGroup(nostrGroupId) { event -> enqueueOutbox(listOf(event)) }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w(TAG, "could not leave $nostrGroupId after a sibling's decline", e)
        }
    }

    // ---- gap fill ------------------------------------------------------------------------------------

    private suspend fun onClaim(
        sender: HexKey,
        event: Event,
        now: Long,
    ) {
        val claim = GapFillClaim.parse(event.content) ?: return
        if (claim.from != sender || !GapFillClaim.isLive(event.createdAt, now)) return
        val roster = roster() ?: return
        if (roster.device(claim.to) == null) return
        val map = claims.getOrPut(claim.chat to claim.to) { HashMap() }
        map[sender] = maxOf(map[sender] ?: 0, event.createdAt + GapFillClaim.LIFETIME_SECS)
    }

    /** What [fillMissingChats] produced: claims to publish now, and the Adds it made. */
    class GapFill(
        val claims: List<OutboundGroupEvent>,
        val adds: List<SiblingAdd>,
    )

    /**
     * `Filling a missing chat`: for each chat requiring `0x800d` that lacks a sibling with "add to all
     * my chats" on, claim it first (458); on a later pass, if this device's live claim is the lowest
     * slot among the live ones, make the Add.
     */
    suspend fun fillMissingChats(now: Long): GapFill {
        val deviceGroupId = trust().trustedNostrGroupId ?: return GapFill(emptyList(), emptyList())
        if (!ownLeafTagged()) return GapFill(emptyList(), emptyList())
        val siblings = eligibleSiblings(requireAddToAll = true)
        val outClaims = ArrayList<OutboundGroupEvent>()
        val adds = ArrayList<SiblingAdd>()
        // Read once per pass: (sibling, suite) pairs this device holds a usable KeyPackage for.
        val stocked =
            keyPackages()
                .held
                .filter { now < it.notAfter }
                .map { it.fromSlot to it.ciphersuite() }
                .toSet()
        for (chat in groupManager.activeGroupIds()) {
            if (chat == deviceGroupId) continue
            val group = groupManager.getGroup(chat) ?: continue
            if (!AccountDevicesV1.isRequired(group.view().extensions)) continue
            val present = leafClaims(chat).map { it.second }.toSet()
            val mlsId = group.groupId.toHexKey()
            for (sibling in siblings) {
                if (DeviceTagV1.Claim.Device(sibling.slot) in present) continue
                // Only stock of the chat's own suite can make the Add; claiming without it would win the
                // claim, come back missing, and keep a device that holds the right stock from filling it.
                if ((sibling.slot to group.cipherSuite.id) !in stocked) continue
                val live = claims.getOrPut(mlsId to sibling.slot) { HashMap() }
                live.entries.removeAll { now >= it.value }
                if (ownSlot !in live) {
                    outClaims.add(deviceGroupEvent(GapFillClaim.KIND, GapFillClaim(ownSlot, sibling.slot, mlsId).content(), now))
                    live[ownSlot] = now + GapFillClaim.LIFETIME_SECS
                    continue
                }
                if (live.keys.minOrNull() != ownSlot) continue
                addSiblingToChat(chat, sibling.slot, now)?.let { adds.add(it) }
            }
        }
        return GapFill(outClaims, adds)
    }

    // ---- post-link inventory -------------------------------------------------------------------------

    /**
     * The approver's report to the new device [slot] of the chats it can expect (477), for a link it
     * approved: every chat requiring `0x800d`, as tokens of the link's KeyPackageRef and the group id.
     */
    suspend fun chatInventory(
        slot: HexKey,
        revision: Long,
        now: Long,
    ): List<OutboundGroupEvent> {
        val roster = roster() ?: return emptyList()
        val entry = roster.device(slot) ?: return emptyList()
        if (entry.linkedBy != ownSlot) return emptyList()
        val ref = entry.announcedKeyPackage ?: return emptyList()
        val deviceGroupId = trust().trustedNostrGroupId
        val open = ArrayList<ByteArray>()
        var closed = 0L
        for (chat in groupManager.activeGroupIds()) {
            if (chat == deviceGroupId) continue
            val group = groupManager.getGroup(chat) ?: continue
            val extensions = group.view().extensions
            val accountLeaves = leafClaims(chat).map { it.second }
            val routing = AppDataDictionary.fromExtensionsOrEmpty(extensions)[NostrRoutingV1.COMPONENT_ID]
            val relays = routing?.let { runCatching { NostrRoutingV1.decode(it).relays }.getOrNull() }.orEmpty()
            when (
                inventoryPlace(
                    requiresAccountDevices = AccountDevicesV1.isRequired(extensions),
                    siblingWelcomeRelays = relays.count { runCatching { NostrRoutingV1.requireValidRelayUrl(it) }.isSuccess },
                    accountLeaves = accountLeaves.size,
                    holdsNewDevice = DeviceTagV1.Claim.Device(slot) in accountLeaves,
                )
            ) {
                InventoryPlace.LISTED -> open.add(group.groupId)
                InventoryPlace.CLOSED -> closed++
            }
        }
        val tokens =
            open
                .map { LinkChatInventory.token(ref.hexToByteArray(), it).toHexKey() }
                .sorted()
        val pages = if (tokens.isEmpty()) listOf(emptyList()) else tokens.chunked(LinkChatInventory.PAGE_SIZE)
        // marmot#527: `closed` counts the chats that take no same-account Add, so the new device can
        // tell its user how many stayed behind. Every page of one revision carries the same count.
        return pages.mapIndexed { i, page ->
            deviceGroupEvent(LinkChatInventory.KIND, LinkChatInventory(slot, ref, revision, now + INVENTORY_LIFETIME_SECS, tokens.size.toLong(), i.toLong(), page, closed).content(), now)
        }
    }

    /** Where one of the approver's chats goes in a post-link inventory. */
    enum class InventoryPlace { LISTED, CLOSED }

    private suspend fun onInventory(
        sender: HexKey,
        roster: DeviceRosterV1,
        event: Event,
        now: Long,
    ) {
        val page = LinkChatInventory.parse(event.content) ?: return
        val t = trust()
        if (page.to != ownSlot || page.link != t.linkedKeyPackageRef || roster.device(ownSlot)?.linkedBy != sender) return
        if (now >= page.expiresAt) return
        val current = inventory
        if (current == null || page.revision > current.first) {
            inventory = Triple(page.revision, page.total, page.chats.toMutableSet())
            inventoryClosed = page.closed
            inventoryExpiresAt = page.expiresAt
        } else if (page.revision == current.first) {
            // Pages of one revision agree on total, closed and deadline; a page that does not is dropped.
            if (page.total != current.second || page.closed != inventoryClosed || page.expiresAt != inventoryExpiresAt) return
            current.third.addAll(page.chats)
        }
    }

    /**
     * How many of the approver's chats take no same-account Add and so stay behind (marmot#527);
     * null without a report.
     */
    fun closedChatsLeftBehind(): Long? = if (inventory == null) null else inventoryClosed

    /** How many chats the approver reported that this new device has not joined yet; null without a report. */
    suspend fun remainingExpectedChats(): Long? {
        val inv = inventory ?: return null
        val ref = trust().linkedKeyPackageRef ?: return null
        val joined =
            groupManager
                .activeGroupIds()
                .mapNotNull { groupManager.getGroup(it) }
                .map { LinkChatInventory.token(ref.hexToByteArray(), it.groupId).toHexKey() }
                .count { it in inv.third }
        return inv.second - joined
    }

    // ---- history deliveries (account-sync.md "History deliveries") ------------------------------------

    private class KeptDelivery(
        val delivery: HistoryDelivery,
        val content: String,
        val key: ByteArray,
        val hash: ByteArray,
        val readAt: Long,
        var ciphertext: ByteArray?,
    ) {
        fun toWork() = DeviceGroupWork.KeptDelivery(content, key, hash, readAt)
    }

    /** Histories this device owes the siblings its own Commits added to chats; persisted in [workStore]. */
    private val owedHistories = ArrayList<DeviceGroupWork.OwedHistory>()

    /** Deliveries read that cannot be imported yet: their chat is not held, or their blob not fetched. Persisted. */
    private val keptDeliveries = ArrayList<KeptDelivery>()

    /** User edits of roster entries, kept until another edit of that entry stands ([stageEditRecovery]). Persisted. */
    private val edits = ArrayList<DeviceGroupWork.KeptEdit>()

    /** (chat Nostr id, ciphertext_sha256) to the `file_key` an imported history brought. Persisted. */
    private val attachmentKeys = LinkedHashMap<Pair<HexKey, HexKey>, HexKey>()

    /** Inbound private KeyPackage requests waiting for room in a full device-group outbox. Persisted. */
    private val pendingKeyPackageRequests = ArrayList<DeviceGroupWork.PendingKeyPackageRequest>()

    /** How many hand-offs answering a deferred request took when they did not fit in the outbox. */
    private val handOffsNeeded = HashMap<DeviceGroupWork.PendingKeyPackageRequest, Int>()

    /** Whether a move is ready but for room in the outbox, as [checkMove] last found it. */
    private var moveWaitsForRoom = false

    /** Whether a rewound device group still owes a small-state re-broadcast once the outbox has room. Persisted. */
    private var rewindBroadcastPending = false

    /** Whether a sibling's broadcast request is still waiting for room in the outbox. Persisted. */
    private var broadcastRequestPending = false

    @Volatile
    private var workLoaded = false

    @Volatile
    private var workLoadFailed = false

    /** Whether the last write of [workStore] did not complete, so its record may lag what is held here. */
    private var workSaveOwed = false
    private val workLoadLock = Mutex()
    private val historySendLock = Mutex()
    private val historyImportLock = Mutex()
    private var workResetGeneration: Long = 0L

    /** Whether [DeviceGroupWorkStore.load] failed so far (meaning [saveWork] is holding off overwriting durable state). */
    val isWorkLoadFailed: Boolean
        get() = workLoadFailed

    /**
     * Optional non-reentrant notification invoked (outside [workLoadLock] on transition into a
     * failure state; callers may hold [lock]) when reading [workStore] throws a non-cancellation
     * error or a persisted record cannot be parsed. Transient I/O errors recover automatically on a
     * later read; permanently corrupt records can be cleared explicitly by the host via [clearWork].
     * Handlers must not re-enter this manager; exceptions thrown by this callback are caught and
     * logged.
     */
    @Volatile
    var onWorkLoadError: ((Throwable) -> Unit)? = null

    /**
     * Loads the persisted work once. Marked loaded only after the load and validation of every nested
     * record succeed: marked before it, a second caller arriving while the first was suspended in the
     * store read could save empty lists over the record. Returns `true` if loaded, or `false` if
     * [workStore.load] or record decoding failed (keeping [isWorkLoadFailed] true and leaving durable
     * storage untouched until a retry succeeds or the host calls [clearWork]).
     */
    private suspend fun loadWork(): Boolean {
        if (workLoaded) return true
        var errorToNotify: Throwable? = null
        workLoadLock.withLock {
            if (workLoaded) return true
            val parsed =
                try {
                    val work = workStore.load()
                    val kept =
                        work?.kept.orEmpty().map { k ->
                            val delivery =
                                HistoryDelivery.parse(k.content)
                                    ?: throw IllegalArgumentException("unparseable kept history delivery in device-group work")
                            KeptDelivery(delivery, k.content, k.key, k.hash, k.readAt, delivery.bundle)
                        }
                    work to kept
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    val firstFailure = !workLoadFailed
                    workLoadFailed = true
                    Log.w(TAG, "unreadable device-group work; keeping persisted record untouched", e)
                    if (firstFailure) errorToNotify = e
                    null
                }
            if (parsed == null) return@withLock
            val (work, parsedKept) = parsed
            val loadedWithPreExistingInMemory =
                owedHistories.isNotEmpty() ||
                    keptDeliveries.isNotEmpty() ||
                    edits.isNotEmpty() ||
                    attachmentKeys.isNotEmpty() ||
                    pendingKeyPackageRequests.isNotEmpty() ||
                    rewindBroadcastPending ||
                    broadcastRequestPending
            if (work != null) {
                work.owed.forEach { owed ->
                    if (owedHistories.none { it.chat == owed.chat && it.slot == owed.slot }) owedHistories.add(owed)
                }
                parsedKept.forEach { k ->
                    if (keptDeliveries.none { it.content == k.content }) keptDeliveries.add(k)
                }
                work.edits.forEach { edit ->
                    if (edits.none { it.slot == edit.slot }) edits.add(edit)
                }
                work.attachmentKeys.forEach {
                    val pair = it.chat to it.ciphertextSha256
                    if (pair !in attachmentKeys) attachmentKeys[pair] = it.fileKey
                }
                work.pendingKeyPackageRequests.forEach { req ->
                    val idx = pendingKeyPackageRequests.indexOfFirst { it.senderSlot == req.senderSlot && it.ciphersuite == req.ciphersuite }
                    if (idx >= 0) {
                        val existing = pendingKeyPackageRequests[idx]
                        pendingKeyPackageRequests[idx] =
                            existing.copy(
                                requestEventId = if (req.requestedAt > existing.requestedAt) req.requestEventId else existing.requestEventId,
                                want = maxOf(existing.want, req.want),
                                requestedAt = maxOf(existing.requestedAt, req.requestedAt),
                            )
                    } else {
                        pendingKeyPackageRequests.add(req)
                    }
                }
                rewindBroadcastPending = rewindBroadcastPending || work.rewindBroadcastPending
                broadcastRequestPending = broadcastRequestPending || work.broadcastRequestPending
            }
            while (keptDeliveries.size > MAX_KEPT_DELIVERIES) keptDeliveries.removeAt(0)
            while (attachmentKeys.size > MAX_ATTACHMENT_KEYS) attachmentKeys.remove(attachmentKeys.keys.first())
            check(pendingKeyPackageRequests.size <= DeviceGroupWork.MAX_PENDING_KEY_PACKAGE_REQUESTS) {
                "pendingKeyPackageRequests exceeds max ${DeviceGroupWork.MAX_PENDING_KEY_PACKAGE_REQUESTS}"
            }
            workLoadFailed = false
            workLoaded = true
            // Persist merged in-memory additions while still holding workLoadLock so a concurrent
            // resetLocalCopy()/clearWork() cannot be overtaken by a stale snapshot write.
            if (loadedWithPreExistingInMemory) saveWork()
        }
        errorToNotify?.let { err ->
            try {
                onWorkLoadError?.invoke(err)
            } catch (cbErr: Exception) {
                if (cbErr is CancellationException) throw cbErr
                Log.w(TAG, "onWorkLoadError callback failed", cbErr)
            }
            return false
        }
        return workLoaded
    }

    /**
     * Strictly clears [workStore] to an empty record first, then clears in-memory device-group work
     * and resets [isWorkLoadFailed], allowing a host to recover explicitly from a permanently
     * unreadable/corrupt work record signaled via [onWorkLoadError] / [isWorkLoadFailed]. Propagates
     * store-save errors without clearing failure status if persistence fails.
     */
    suspend fun clearWork() {
        lock.withLock {
            workLoadLock.withLock {
                workStore.save(DeviceGroupWork())
                owedHistories.clear()
                keptDeliveries.clear()
                edits.clear()
                attachmentKeys.clear()
                pendingKeyPackageRequests.clear()
                rewindBroadcastPending = false
                broadcastRequestPending = false
                imported.clear()
                workResetGeneration++
                workLoaded = true
                workLoadFailed = false
            }
        }
    }

    private fun buildDeviceGroupWork(): DeviceGroupWork =
        DeviceGroupWork(
            owed = owedHistories.toList(),
            kept = keptDeliveries.map { it.toWork() },
            edits = edits.toList(),
            attachmentKeys = attachmentKeys.map { (k, v) -> DeviceGroupWork.AttachmentKey(k.first, k.second, v) },
            pendingKeyPackageRequests = pendingKeyPackageRequests.toList(),
            rewindBroadcastPending = rewindBroadcastPending,
            broadcastRequestPending = broadcastRequestPending,
        )

    private suspend fun saveWorkStrict() {
        check(workLoaded) { "cannot strictly save device-group work before initial load succeeds" }
        workSaveOwed = true
        workStore.save(buildDeviceGroupWork())
        workSaveOwed = false
    }

    private suspend fun saveWork() {
        if (!workLoaded) {
            Log.w(TAG, "skipping device-group work save until initial load succeeds")
            return
        }
        try {
            saveWorkStrict()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w(TAG, "could not save the device-group work", e)
        }
    }

    /** [saveWork] for a change of [keptDeliveries] alone, which a store may write without the rest. */
    private suspend fun saveKept(
        added: List<KeptDelivery> = emptyList(),
        removed: List<KeptDelivery> = emptyList(),
    ) {
        if (added.isEmpty() && removed.isEmpty()) return
        // After a failed write the record misses more than this change: only a whole save repairs it.
        if (!workLoaded || workSaveOwed) return saveWork()
        workSaveOwed = true
        val written =
            try {
                workStore.updateKept(added.map { it.toWork() }, removed.map { it.toWork() })
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not update the kept history deliveries", e)
                return
            }
        if (written) workSaveOwed = false else saveWork()
    }

    /** Removes the kept deliveries read a week ago or more, and returns them. */
    private fun removeExpiredKept(now: Long): List<KeptDelivery> {
        val expired = keptDeliveries.filter { now >= it.readAt + HistoryDelivery.LIFETIME_SECS }
        keptDeliveries.removeAll(expired)
        return expired
    }

    private suspend fun owe(
        nostrGroupId: HexKey,
        slot: HexKey,
        now: Long,
        expectedGeneration: Long? = null,
        expectedDeviceGroupId: HexKey? = null,
    ) {
        lock.withLock {
            if (expectedGeneration != null && (workResetGeneration != expectedGeneration || trust().trustedNostrGroupId != expectedDeviceGroupId)) {
                return@withLock
            }
            val loaded = loadWork()
            owedHistories.removeAll { it.chat == nostrGroupId && it.slot == slot }
            owedHistories.add(DeviceGroupWork.OwedHistory(nostrGroupId, slot, now))
            if (loaded) saveWork()
        }
    }

    /** Events a history delivery brought into [nostrGroupId], already in the message store. */
    class ImportedHistory(
        val nostrGroupId: HexKey,
        val events: List<Event>,
        /** Each event's id to the MLS epoch its bundle gave it. */
        val epochs: Map<HexKey, Long> = emptyMap(),
    )

    private val imported = ArrayList<ImportedHistory>()

    /**
     * Fetches a Blossom blob by its URL, reading at most `maxBytes`; null when it cannot now. Set by an
     * app that lets this device contact the servers a delivery names; without it a Blossom delivery
     * is kept until it expires, and only inline ones import.
     */
    @Volatile
    var historyBlobFetcher: (suspend (url: String, maxBytes: Long) -> ByteArray?)? = null

    /**
     * Uploads one bundle's ciphertext to Blossom servers of the app's choosing (BUD-02 `/upload`),
     * returning the base URLs of the servers that hold it now (one to four), or null when no upload
     * succeeded. Set by an app with Blossom servers: a history longer than [MAX_HISTORY_BUNDLES]
     * inline bundles then goes out as up to [MAX_HISTORY_BUNDLES] bundles of up to
     * [BLOSSOM_BUNDLE_MAX_PLAINTEXT] bytes each through Blossom. Without it the newest inline
     * bundles go and the older history is left out.
     */
    @Volatile
    var historyBlobUploader: (suspend (ciphertext: ByteArray) -> List<String>?)? = null

    /**
     * Runs before the events of a history bundle that this device does not hold yet are stored,
     * with the chat's Nostr group id and those events, so the app can write down what it needs
     * about them durably first (for instance that they count as read: imported history is old
     * news, and a process that dies between the store and [drainImportedHistory] would otherwise
     * restore it as unread). Called only when the bundle brings at least one such event, once per
     * bundle, possibly more than once for the same events when an earlier call threw; nothing of the
     * bundle (events, moderation verdicts, attachment keys) is stored yet when it runs.
     *
     * A throw other than a cancellation refuses the bundle: nothing of it is stored and nothing is
     * reported to [drainImportedHistory], and its delivery stays kept, like one whose blob could not
     * be fetched yet, to be tried again by the next [importKeptHistory] pass (the app's timer, a
     * [refresh], a new delivery) until it expires a week after it was read. A cancellation
     * propagates. It runs under this manager's lock: it must not call back into this manager.
     *
     * **Idempotency:** Implementations must be idempotent. If persisting later in the bundle fails
     * mid-loop (so the delivery stays kept), any event not yet complete in the message store will
     * be passed to this hook again on retry.
     */
    @Volatile
    var beforeHistoryImport: (suspend (nostrGroupId: HexKey, events: List<Event>) -> Unit)? = null

    /**
     * Typed variant of [beforeHistoryImport] that delivers each fresh item's full [HistoryEvent]
     * metadata (`epoch`, `retention`, `grant`, `keys`). When set, preferred over [beforeHistoryImport],
     * and carries the same lock and idempotency requirements across mid-loop persistence retries.
     */
    @Volatile
    var beforeHistoryImportEvents: (suspend (nostrGroupId: HexKey, events: List<HistoryEvent>) -> Unit)? = null

    /** The histories imported since the last call, for the app to show. */
    fun drainImportedHistory(): List<ImportedHistory> = imported.toList().also { imported.clear() }

    /** How many histories this device still owes ([historyDeliveries] sends them). */
    fun owedHistoryCount(): Int = owedHistories.size

    /** How many deliveries wait for their chat or their blob. */
    fun keptHistoryCount(): Int = keptDeliveries.size

    /**
     * The `file_key` an imported history gave for the attachment whose ciphertext hashes to
     * [ciphertextSha256] in [nostrGroupId], for a file of an epoch this device never held.
     */
    fun importedFileKey(
        nostrGroupId: HexKey,
        ciphertextSha256: HexKey,
    ): ByteArray? = attachmentKeys[nostrGroupId to ciphertextSha256]?.hexToByteArray()

    private class PreparedBlossomBundle(
        val key: ByteArray,
        val ciphertext: ByteArray,
        val hash: ByteArray,
    )

    private class PreparedHistoryExport(
        val owed: DeviceGroupWork.OwedHistory,
        val inlineEvents: List<OutboundGroupEvent>?,
        val historyKey: ByteArray,
        val chat: HexKey,
        val suite: MlsCipherSuite,
        val blossomBundles: List<PreparedBlossomBundle> = emptyList(),
    )

    /**
     * `Sending`: the deliveries of every history this device owes, while its own leaf is tagged: each
     * sibling still in the roster with "bring chat history" on and a history key gets the chat as this
     * device holds it, with its moderation grants and attachment keys. A history that fits
     * [MAX_HISTORY_BUNDLES] inline bundles goes inline; a longer one goes through Blossom when the app
     * set a [historyBlobUploader] (its newest [MAX_HISTORY_BUNDLES] bundles), else as its newest
     * inline bundles. Returns the events to publish in the device group; a history is forgotten once
     * its deliveries are built, and stays owed when building it, an upload or [loadWork] failed.
     */
    suspend fun historyDeliveries(now: Long): List<OutboundGroupEvent> =
        historySendLock.withLock {
            val snapshot =
                lock.withLock {
                    if (!loadWork()) return@withLock null
                    val expired = owedHistories.removeAll { now >= it.owedAt + HistoryDelivery.LIFETIME_SECS }
                    if (owedHistories.isEmpty() || !ownLeafTagged()) {
                        if (owedHistories.isNotEmpty()) {
                            val nostrId = trust().trustedNostrGroupId
                            val view = nostrId?.let { groupManager.getGroup(it) }?.view()
                            val leaf = view?.let { it.leafNode(it.myLeafIndex) }
                            val claim = leaf?.let { l -> roster()?.let { DeviceTagV1.read(l, it, tagSuite()) } }
                            Log.d(TAG) { "${owedHistories.size} owed histories wait for this device's leaf to carry its tag (group ${view != null}, claim $claim, slot ${ownSlot.take(8)})" }
                        }
                        if (expired) saveWork()
                        return@withLock null
                    }
                    val roster =
                        roster() ?: run {
                            if (expired) saveWork()
                            return@withLock null
                        }
                    if (expired) saveWork()
                    val gen = workResetGeneration
                    val suite = tagSuite()
                    val uploader = historyBlobUploader
                    val prepared =
                        owedHistories.toList().mapNotNull { owed ->
                            try {
                                prepareDeliveriesFor(owed, roster, suite, uploader, now)
                            } catch (e: Exception) {
                                if (e is CancellationException) throw e
                                Log.w(TAG, "could not build the history of ${owed.chat.take(8)} for ${owed.slot.take(8)}", e)
                                // Still owed: a read that failed once must not lose the history for good.
                                null
                            }
                        }
                    Triple(gen, uploader, prepared)
                } ?: return@withLock emptyList()

            val (gen, uploader, prepared) = snapshot
            val uploadedByOwed = HashMap<DeviceGroupWork.OwedHistory, List<List<String>>?>()
            if (uploader != null) {
                for (item in prepared) {
                    if (item.inlineEvents == null && item.blossomBundles.isNotEmpty()) {
                        val urls = ArrayList<List<String>>(item.blossomBundles.size)
                        var failed = false
                        for (bundle in item.blossomBundles) {
                            val servers =
                                try {
                                    uploader(bundle.ciphertext)
                                } catch (e: Exception) {
                                    if (e is CancellationException) throw e
                                    Log.w(TAG, "could not upload a history bundle of ${item.owed.chat.take(8)}", e)
                                    null
                                }?.filter { HistoryDelivery.isServerUrl(it) }
                                    ?.distinct()
                                    ?.take(HistoryDelivery.MAX_SERVERS)
                            if (servers.isNullOrEmpty()) {
                                failed = true
                                break
                            }
                            urls.add(servers)
                        }
                        uploadedByOwed[item.owed] = if (failed) null else urls
                    }
                }
            }

            lock.withLock {
                if (workResetGeneration != gen || !ownLeafTagged()) return@withLock emptyList()
                val out = ArrayList<OutboundGroupEvent>()
                var mutated = false
                for (item in prepared) {
                    if (item.owed !in owedHistories) continue
                    val built: List<OutboundGroupEvent>? =
                        if (item.inlineEvents != null) {
                            item.inlineEvents
                        } else {
                            val urlsPerBundle = uploadedByOwed[item.owed]
                            if (urlsPerBundle == null) {
                                null
                            } else {
                                item.blossomBundles.zip(urlsPerBundle).map { (bundle, servers) ->
                                    val sealed = HistoryDelivery.seal(item.historyKey, ownSlot, item.owed.slot, item.chat, bundle.key, bundle.hash, item.suite)
                                    deviceGroupEvent(HistoryDelivery.KIND, HistoryDelivery(ownSlot, item.owed.slot, item.chat, sealed, null, servers).content(), now)
                                }
                            }
                        }
                    if (built == null) continue
                    if (owedHistories.remove(item.owed)) mutated = true
                    out.addAll(built)
                }
                if (mutated) saveWork()
                out
            }
        }

    private suspend fun prepareDeliveriesFor(
        owed: DeviceGroupWork.OwedHistory,
        roster: DeviceRosterV1,
        suite: MlsCipherSuite,
        uploader: (suspend (ciphertext: ByteArray) -> List<String>?)?,
        now: Long,
    ): PreparedHistoryExport {
        val entry = roster.device(owed.slot)
        // A key of another KEM than the device group's is no history key here: no history for it.
        val historyKey = entry?.historyKey?.takeIf { HistoryKeys.fits(it, suite) }?.hexToByteArray()
        val group = groupManager.getGroup(owed.chat)
        val chat = group?.groupId?.toHexKey()
        if (entry == null || !entry.bringHistory || historyKey == null || chat == null || !HistoryBundles.isChat(chat)) {
            Log.d(TAG) { "history of ${owed.chat.take(8)} for ${owed.slot.take(8)} forgotten: device ${entry != null}, bring ${entry?.bringHistory}, key ${historyKey != null}, chat ${chat != null}" }
            return PreparedHistoryExport(owed, emptyList(), ByteArray(0), "", suite)
        }
        val events = historyOf(owed.chat, now)
        Log.d(TAG) { "history of ${owed.chat.take(8)} for ${owed.slot.take(8)}: ${events.size} event(s)" }
        val inline = HistoryBundles.split(chat, events, HistoryBundles.inlineMaxPlaintext(suite))
        if (inline.size <= MAX_HISTORY_BUNDLES || uploader == null) {
            val builtInline =
                inline.takeLast(MAX_HISTORY_BUNDLES).mapNotNull { plaintext ->
                    val (key, ciphertext) = HistoryBundles.encrypt(plaintext.encodeToByteArray())
                    val sealed = HistoryDelivery.seal(historyKey, ownSlot, owed.slot, chat, key, HistoryDelivery.hash(ciphertext), suite)
                    val content = HistoryDelivery(ownSlot, owed.slot, chat, sealed, ciphertext, null).content()
                    if (content.encodeToByteArray().size > HistoryDelivery.MAX_CONTENT_BYTES) null else deviceGroupEvent(HistoryDelivery.KIND, content, now)
                }
            return PreparedHistoryExport(owed, builtInline, historyKey, chat, suite)
        }
        val preparedBundles =
            HistoryBundles.split(chat, events, BLOSSOM_BUNDLE_MAX_PLAINTEXT).takeLast(MAX_HISTORY_BUNDLES).map { plaintext ->
                val (key, ciphertext) = HistoryBundles.encrypt(plaintext.encodeToByteArray())
                PreparedBlossomBundle(key, ciphertext, HistoryDelivery.hash(ciphertext))
            }
        return PreparedHistoryExport(owed, null, historyKey, chat, suite, preparedBundles)
    }

    /**
     * Every app event of the chat this device holds with its epoch, unexpired, in chat order, with the
     * moderation verdict this device holds for a review label or an admin removal (`grant`) and the
     * `file_key` of each encrypted-media attachment it can open (`keys`).
     */
    private suspend fun historyOf(
        nostrGroupId: HexKey,
        now: Long,
    ): List<HistoryEvent> {
        val m = manager ?: return emptyList()
        val stored = m.storedHistory(nostrGroupId)
        val epochs = stored.epochs
        val expiries = stored.expiries
        return stored.messages
            .mapNotNull { json ->
                val event = Event.fromJsonOrNull(json) ?: return@mapNotNull null
                val epoch = epochs[event.id] ?: return@mapNotNull null
                if (MarmotDeviceGroupKinds.isDeviceGroupKind(event.kind)) return@mapNotNull null
                val expiry = expiries[event.id]
                if (expiry != null && expiry <= now) return@mapNotNull null
                val grant = if (HistoryBundles.carriesGrant(event.kind)) m.moderationVerdict(nostrGroupId, event.id) else null
                HistoryEvent(event, epoch, expiry?.let { (it - event.createdAt).coerceAtLeast(1) }, grant, attachmentKeysOf(m, nostrGroupId, event, epoch))
            }.distinctBy { it.event.id }
            .sortedBy { it.position }
    }

    /** The `file_key` of each encrypted-media attachment of [event] this device can give. */
    private suspend fun attachmentKeysOf(
        m: MarmotManager,
        nostrGroupId: HexKey,
        event: Event,
        epoch: Long,
    ): List<HistoryAttachmentKey> {
        val references = HistoryBundles.mediaReferences(event)
        if (references.isEmpty()) return emptyList()
        val secret = m.mediaSecretAtEpoch(nostrGroupId, epoch)
        return references.mapNotNull { reference ->
            val hash = reference.ciphertextSha256.toHexKey()
            val key = secret?.let { EncryptedMediaV2.fileKeyOf(it, reference) } ?: importedFileKey(nostrGroupId, hash) ?: return@mapNotNull null
            HistoryAttachmentKey(hash, key.toHexKey())
        }
    }

    private suspend fun onHistoryDelivery(
        sender: HexKey,
        event: Event,
        now: Long,
    ) {
        val loaded = loadWork()
        val delivery = HistoryDelivery.parse(event.content) ?: return
        if (delivery.to != ownSlot || delivery.from != sender) return
        val seed = trust().tagSigningSeed?.hexToByteArray() ?: return
        val suite = tagSuite()
        val (key, hash) = HistoryDelivery.open(HistoryKeys.keyPair(seed, suite).privateKey, delivery.from, delivery.to, delivery.chat, delivery.sealed, suite) ?: return
        if (keptDeliveries.any { it.content == event.content }) return
        val evicted = ArrayList<KeptDelivery>()
        if (keptDeliveries.size >= MAX_KEPT_DELIVERIES) {
            if (!loaded) {
                Log.w(TAG, "holding existing unpersisted kept deliveries while work load is failed; skipping overflow arrival for ${delivery.chat.take(8)}")
                return
            }
            evicted.add(keptDeliveries.removeAt(0))
        }
        val kept = KeptDelivery(delivery, event.content, key, hash, now, delivery.bundle)
        keptDeliveries.add(kept)
        if (!loaded) return
        saveKept(added = listOf(kept), removed = evicted)
        importKeptHistoryLocked(now)
    }

    private class BlobFetchTarget(
        val content: String,
        val blossom: List<String>,
        val hash: ByteArray,
    )

    /**
     * Imports every kept delivery that can be now: its chat is held and its ciphertext is at hand,
     * fetched from one of its Blossom servers with [fetch] and a [historyBlobFetcher]. Deliveries a
     * week old, or whose sender left the roster, are dropped. The app calls this on its timer.
     */
    suspend fun importKeptHistory(
        now: Long,
        fetch: Boolean = true,
    ) {
        if (!fetch) {
            lock.withLock { importKeptHistoryLocked(now) }
            return
        }
        historyImportLock.withLock {
            val fetchPlan =
                lock.withLock {
                    if (!loadWork()) return@withLock null
                    saveKept(removed = removeExpiredKept(now))
                    if (keptDeliveries.isEmpty()) return@withLock null
                    val roster = roster() ?: return@withLock null
                    val gen = workResetGeneration
                    val targets =
                        keptDeliveries.mapNotNull { kept ->
                            if (roster.device(kept.delivery.from) == null || nostrIdOf(kept.delivery.chat) == null || kept.ciphertext != null) {
                                null
                            } else {
                                BlobFetchTarget(kept.content, kept.delivery.blossom.orEmpty(), kept.hash)
                            }
                        }
                    gen to targets
                } ?: return@withLock

            val (gen, targets) = fetchPlan
            val fetched = HashMap<String, ByteArray>()
            for (target in targets) {
                val bytes = fetchBlob(target.blossom, target.hash)
                if (bytes != null) fetched[target.content] = bytes
            }

            lock.withLock {
                if (workResetGeneration != gen) return@withLock
                if (fetched.isNotEmpty()) {
                    for (kept in keptDeliveries) {
                        if (kept.ciphertext == null) kept.ciphertext = fetched[kept.content]
                    }
                }
                importKeptHistoryLocked(now)
            }
        }
    }

    private suspend fun importKeptHistoryLocked(now: Long) {
        if (!loadWork()) return
        val removed = ArrayList(removeExpiredKept(now))
        val roster = if (keptDeliveries.isEmpty()) null else roster()
        if (roster == null) {
            saveKept(removed = removed)
            return
        }
        for (kept in keptDeliveries.toList()) {
            if (roster.device(kept.delivery.from) == null) {
                keptDeliveries.remove(kept)
                removed.add(kept)
                continue
            }
            val nostrId = nostrIdOf(kept.delivery.chat) ?: continue
            val ciphertext = kept.ciphertext ?: continue
            if (!HistoryDelivery.hash(ciphertext).contentEquals(kept.hash)) {
                // Other bytes than the sealed hash: an inline one is dropped, a fetched one is tried again.
                if (kept.delivery.bundle != null) {
                    keptDeliveries.remove(kept)
                    removed.add(kept)
                } else {
                    kept.ciphertext = null
                }
                continue
            }
            val plaintext = HistoryBundles.decrypt(ciphertext, kept.key)
            val bundle = plaintext?.let { HistoryBundles.parse(it.decodeToString(), kept.delivery.chat, now) }
            if (bundle != null && !importBundle(nostrId, bundle)) {
                // Refused by hook or failed to persist events/keys: kept with its ciphertext for retry.
                kept.ciphertext = ciphertext
                continue
            }
            // Imported, or a bundle that does not open or parse, which no later pass would open.
            keptDeliveries.remove(kept)
            removed.add(kept)
        }
        saveKept(removed = removed)
    }

    private suspend fun fetchBlob(
        servers: List<String>,
        hash: ByteArray,
    ): ByteArray? {
        val fetcher = historyBlobFetcher ?: return null
        for (server in servers) {
            val bytes =
                try {
                    fetcher(HistoryDelivery.blobUrl(server, hash), MAX_BUNDLE_CIPHERTEXT.toLong())
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    null
                }
            if (bytes != null && bytes.size <= MAX_BUNDLE_CIPHERTEXT && HistoryDelivery.hash(bytes).contentEquals(hash)) return bytes
        }
        return null
    }

    /**
     * Adds the events of [bundle] this device does not hold yet; never touches the ones it holds. A
     * review label's or admin removal's `grant` becomes its recorded authority before the event is
     * stored, and the attachment keys are kept for files of epochs this device never held.
     *
     * [beforeHistoryImportEvents] (or [beforeHistoryImport]) runs first, with only the fresh
     * events not yet complete in the store. Returns `false` when the store cannot be read, when the hook throws, when persisting any
     * fresh event fails, or when persisting imported attachment keys fails (so the caller keeps the
     * delivery for retry). Returns `true` otherwise, including when nothing is missing.
     */
    private suspend fun importBundle(
        nostrGroupId: HexKey,
        bundle: HistoryBundles.Parsed,
    ): Boolean {
        val m = manager ?: return true
        val stored =
            try {
                m.storedHistory(nostrGroupId)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not read what ${nostrGroupId.take(8)} holds; the delivery is kept", e)
                return false
            }
        val storedEpochs = stored.epochs
        val storedIds = stored.messages.mapNotNullTo(HashSet()) { Event.fromJsonOrNull(it)?.id }
        val storedExpiries = stored.expiries
        val seen = HashSet<HexKey>()
        val fresh = ArrayList<HistoryEvent>()
        val missingKeysFromStored = ArrayList<Pair<HexKey, HexKey>>()
        for (item in bundle.events) {
            val id = item.event.id
            if (!seen.add(id)) continue
            val completeInStore =
                id in storedIds &&
                    id in storedEpochs &&
                    (item.retention == null || item.retention <= 0L || id in storedExpiries)
            if (completeInStore) {
                item.keys.forEach { k ->
                    if (attachmentKeys[nostrGroupId to k.ciphertextSha256] != k.fileKey) {
                        missingKeysFromStored.add(k.ciphertextSha256 to k.fileKey)
                    }
                }
            } else {
                fresh.add(item)
            }
        }
        if (fresh.isEmpty() && missingKeysFromStored.isEmpty()) return true
        val pendingKeys = ArrayList<Pair<HexKey, HexKey>>()
        if (fresh.isNotEmpty()) {
            val hookEvents = beforeHistoryImportEvents
            val hook = beforeHistoryImport
            if (hookEvents != null || hook != null) {
                try {
                    if (hookEvents != null) {
                        hookEvents(nostrGroupId, fresh)
                    } else if (hook != null) {
                        hook(nostrGroupId, fresh.map { it.event })
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    Log.w(TAG, "the app refused ${fresh.size} imported event(s) of ${nostrGroupId.take(8)}; the delivery is kept", e)
                    return false
                }
            }
            for (item in fresh) {
                try {
                    item.grant?.let { granted -> m.recordImportedModerationVerdict(nostrGroupId, item.event.id, granted) }
                    m.persistImportedHistoryEvent(nostrGroupId, item)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    Log.w(TAG, "persisting imported history for ${nostrGroupId.take(8)} failed; the delivery is kept", e)
                    return false
                }
                item.keys.forEach { k ->
                    if (attachmentKeys[nostrGroupId to k.ciphertextSha256] != k.fileKey) {
                        pendingKeys.add(k.ciphertextSha256 to k.fileKey)
                    }
                }
            }
        }
        val keysToPersist = (pendingKeys + missingKeysFromStored).distinct()
        if (keysToPersist.isNotEmpty()) {
            val previousAttachmentKeys = LinkedHashMap(attachmentKeys)
            keysToPersist.forEach { (hash, fileKey) ->
                attachmentKeys[nostrGroupId to hash] = fileKey
            }
            while (attachmentKeys.size > MAX_ATTACHMENT_KEYS) attachmentKeys.remove(attachmentKeys.keys.first())
            try {
                saveWorkStrict()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                attachmentKeys.clear()
                attachmentKeys.putAll(previousAttachmentKeys)
                Log.w(TAG, "persisting imported attachment keys for ${nostrGroupId.take(8)} failed; the delivery is kept", e)
                return false
            }
        }
        if (fresh.isNotEmpty()) {
            imported.add(ImportedHistory(nostrGroupId, fresh.map { it.event }, fresh.associate { it.event.id to it.epoch }))
            Log.d(TAG) { "imported ${fresh.size} event(s) of history into ${nostrGroupId.take(8)}" }
        }
        return true
    }

    // ---- sign-ins ------------------------------------------------------------------------------------

    /** A KeyPackage publication of this account: its slot and `created_at`. */
    data class Publication(
        val slot: HexKey,
        val createdAt: Long,
    )

    enum class SignInClass {
        /** This device's own slot. */
        OWN,

        /** A device in the trusted roster. */
        LINKED,

        /** Rejected in the roster or by this device. */
        REJECTED,

        /** Published no later than a removal this device saw: no sign-in (MDK `2d509151`). */
        REMOVED,

        /** Returned by the first check: signed in before this device. */
        ALREADY_SIGNED_IN,

        /** Appeared after the first check: ask the user whether it was them. */
        NEW_SIGN_IN,
    }

    /**
     * `New sign-ins`: classifies the account's current publications. The first call records the slots
     * it saw as the first check ([recordFirstCheck]); a slot that check returned is "already signed
     * in", any other unrecognized slot is new. A slot a roster held as `removed` raises nothing for a
     * publication no later than that removal plus [DIRECTORY_SKEW_SECS].
     */
    suspend fun classifySignIns(publications: List<Publication>): Map<HexKey, SignInClass> {
        val t = trust()
        val roster = roster()
        val first = t.firstCheckSlots?.toSet()
        val latest = publications.groupBy { it.slot }.mapValues { (_, p) -> p.maxOf { it.createdAt } }
        return latest.mapValues { (slot, createdAt) ->
            when {
                slot == ownSlot -> {
                    SignInClass.OWN
                }

                roster?.device(slot) != null -> {
                    SignInClass.LINKED
                }

                roster?.rejectedSlot(slot)?.reason == RejectionReasonV1.NOT_ME || t.ownRejections.any { it.slot == slot } -> {
                    SignInClass.REJECTED
                }

                roster?.rejectedSlot(slot)?.reason == RejectionReasonV1.REMOVED -> {
                    SignInClass.REMOVED
                }

                t.removedSlots.any { it.slot == slot } -> {
                    // A removed device comes back only in a new slot: a later publication in the old
                    // one is a new sign-in, whatever the first check saw.
                    if (t.removedSlots.any { it.slot == slot && createdAt <= it.time + DIRECTORY_SKEW_SECS }) SignInClass.REMOVED else SignInClass.NEW_SIGN_IN
                }

                first != null && slot in first -> {
                    SignInClass.ALREADY_SIGNED_IN
                }

                else -> {
                    SignInClass.NEW_SIGN_IN
                }
            }
        }
    }

    /** Records the first complete read's slots, once; later calls change nothing. */
    suspend fun recordFirstCheck(slots: Collection<HexKey>) {
        val t = trust()
        if (t.firstCheckSlots == null) saveTrust(t.copy(firstCheckSlots = slots.distinct().sorted()))
    }

    /**
     * "This wasn't me": keeps the rejection and, in the trusted device group while the roster has no
     * entry for the slot, returns the Commit that records a `not_me` rejected slot.
     */
    suspend fun rejectSignIn(
        slot: HexKey,
        now: Long,
    ): Staged? =
        lock.withLock {
            val t = trust()
            if (t.ownRejections.none { it.slot == slot }) saveTrust(t.copy(ownRejections = t.ownRejections + DeviceGroupTrust.SlotTime(slot, now)))
            val roster = roster() ?: return@withLock null
            if (roster.device(slot) != null || roster.rejectedSlot(slot) != null) return@withLock null
            return@withLock stageRosterUpdate(emptyList(), listOf(RosterOperationV1.SetRejectedSlot(RejectedSlotV1(slot, RejectionReasonV1.NOT_ME, now))))
        }

    // =================================================================================================
    // The account's post-quantum seed (kind 478, `account-identity-proof-v3.md` "Account seed transfer")
    // =================================================================================================

    /**
     * A seed this device sent and its recipient has not taken up: when to repeat it, the wait after,
     * and the key the recipient's leaf proved when it went out. A leaf that later proves another key
     * (the recipient lost its seed) starts over: due at once, the wait back at an hour.
     */
    private class SeedRepeat(
        var due: Long,
        var after: Long,
        val leafKey: ByteArray?,
    )

    /** Repeats by (device group, recipient slot). Memory only, as MDK's: a restart sends again at once. */
    private val seedRepeats = HashMap<Pair<HexKey, HexKey>, SeedRepeat>()

    /** One kind 478 to publish in the device group, to [slot]. Tell [accountPqSeedSent] once a relay took it. */
    class AccountPqSeedSend(
        val slot: HexKey,
        val event: OutboundGroupEvent,
    )

    /** Why a kind 478 was not taken, the reason codes MDK logs as `DeviceGroupRefused`. Never the content. */
    enum class SeedRefusal(
        val code: String,
    ) {
        MALFORMED("malformed_account_pq_seed"),
        TAGGED("account_pq_seed_tags"),
        CLASSICAL_DEVICE_GROUP("classical_device_group"),
        FOUNDER_TAKES_NO_SEED("founder_takes_no_seed"),
        UNKNOWN_SIBLING("unknown_sibling"),
        SENDER_NOT_LINKER("sender_not_tagged"),
        KEY_MISMATCH("account_pq_seed_key_mismatch"),
        STORE_UNAVAILABLE("account_pq_seed_store_unavailable"),
    }

    /** The last kind 478 this device refused, for diagnostics and tests; null before any. */
    @Volatile
    var lastSeedRefusal: SeedRefusal? = null
        private set

    /** Whether the trusted device group runs a post-quantum ciphersuite, the only one a seed travels in. */
    fun isPostQuantumDeviceGroup(): Boolean = deviceGroup()?.cipherSuite?.isPostQuantum == true

    /** The verified `0x8011` key of each tagged leaf of the device group, by slot (null for a leaf without one). */
    private fun deviceGroupLeafPqKeys(): Map<HexKey, ByteArray?> {
        val group = deviceGroup() ?: return emptyMap()
        val view = group.view()
        val roster = DeviceRosterRules.rosterOf(view.extensions) ?: return emptyMap()
        val suite = MlsCiphersuite.fromId(group.cipherSuite.id) ?: return emptyMap()
        val out = HashMap<HexKey, ByteArray?>()
        for (i in 0 until view.leafCount) {
            val leaf = view.leafNode(i) ?: continue
            if (view.memberIdentityHex(i) != signer.pubKey) continue
            val slot = (DeviceTagV1.read(leaf, roster, tagSuite()) as? DeviceTagV1.Claim.Device)?.slot ?: continue
            if (slot !in out) out[slot] = AccountIdentityProofs.verifiedPqPubKey(leaf, suite)
        }
        return out
    }

    /** The key this device signs `0x8011` proofs with, or null without a post-quantum identity or while its store cannot answer. */
    private suspend fun ownPqKeyOrNull(): ByteArray? =
        try {
            manager?.pqKeyPairOrNull()?.publicKey
        } catch (e: AccountPqSeedUnavailableException) {
            null
        }

    /**
     * MDK's `holds_account_key`: this device's own leaf carries [ownKey], and its linker, while it has
     * a leaf with a key, carries the same one. Only such a device passes its key on: one still
     * waiting for its own linker's seed would hand down a key it is about to give up.
     */
    private fun holdsAccountKey(
        leaves: Map<HexKey, ByteArray?>,
        ownKey: ByteArray,
        roster: DeviceRosterV1,
    ): Boolean {
        fun carries(slot: HexKey) = leaves[slot]?.contentEquals(ownKey) == true
        val linker = roster.device(ownSlot)?.linkedBy
        return carries(ownSlot) && (linker == null || leaves[linker] == null || carries(linker))
    }

    /**
     * The kind 478s due now (MDK `try_account_pq_seed_upkeep`): to every `active` device this one
     * linked whose device-group leaf carries a `0x8011` for another key, while the device group is
     * post-quantum, this device's leaf is tagged, it [holdsAccountKey] and its stored seed derives
     * the key it signs with. Each goes out at once, then again an hour later, four times longer each
     * time up to a day, until the recipient's leaf carries this device's key. Run it before the
     * chat adds of a maintenance pass. Never logs the seed.
     */
    suspend fun accountPqSeedSendsDue(now: Long): List<AccountPqSeedSend> =
        lock.withLock {
            val m = manager ?: return@withLock emptyList()
            val t = trust()
            val nostrId = t.trustedNostrGroupId?.takeIf { !t.unlinked }
            val group = nostrId?.let { groupManager.getGroup(it) }
            if (nostrId == null || group == null || !group.isLocalMember()) {
                seedRepeats.clear()
                return@withLock emptyList()
            }
            if (!ownLeafTagged()) return@withLock emptyList()
            if (!group.cipherSuite.isPostQuantum) {
                seedRepeats.clear()
                return@withLock emptyList()
            }
            val ownKey =
                ownPqKeyOrNull() ?: run {
                    seedRepeats.clear()
                    return@withLock emptyList()
                }
            val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return@withLock emptyList()
            val leaves = deviceGroupLeafPqKeys()
            if (!holdsAccountKey(leaves, ownKey, roster)) return@withLock emptyList()
            val recipients =
                roster.devices
                    .filter { d ->
                        val key = leaves[d.slot]
                        d.slot != ownSlot && d.linkedBy == ownSlot && d.status == DeviceStatusV1.ACTIVE && key != null && !key.contentEquals(ownKey)
                    }.map { it.slot }
                    .toSet()
            seedRepeats.keys.retainAll { (g, slot) -> g == nostrId && slot in recipients }
            val due =
                recipients
                    .filter { slot ->
                        val repeat = seedRepeats[nostrId to slot]
                        repeat == null || now >= repeat.due || !leaves[slot].contentEquals(repeat.leafKey)
                    }.sorted()
            if (due.isEmpty()) return@withLock emptyList()
            val seed =
                try {
                    m.pqIdentity?.seedForTransfer()
                } catch (e: AccountPqSeedUnavailableException) {
                    null
                } ?: return@withLock emptyList()
            try {
                // The store and the signing key agree except after a switch that did not finish:
                // send nothing until the next open finishes it.
                if (!MlDsa44.keyPairFromSeed(seed).publicKey.contentEquals(ownKey)) return@withLock emptyList()
                due.map { slot ->
                    val transfer = AccountPqSeedTransfer(slot, seed.copyOf())
                    val event =
                        try {
                            deviceGroupEvent(AccountPqSeedTransfer.KIND, transfer.content(), now)
                        } finally {
                            transfer.wipe()
                        }
                    AccountPqSeedSend(slot, event)
                }
            } finally {
                seed.fill(0)
            }
        }

    /** A relay accepted the kind 478 to [slot] sent at [sentAt]: the next one waits (1 h, then x4 up to 24 h). */
    suspend fun accountPqSeedSent(
        slot: HexKey,
        sentAt: Long,
    ) {
        lock.withLock {
            val nostrId = trust().trustedNostrGroupId ?: return@withLock
            val leafKey = deviceGroupLeafPqKeys()[slot]
            val repeat =
                seedRepeats[nostrId to slot]?.takeIf { it.leafKey.contentEquals(leafKey) }
                    ?: SeedRepeat(sentAt, SEED_REPEAT_SECS, leafKey).also { seedRepeats[nostrId to slot] = it }
            repeat.due = sentAt + repeat.after
            repeat.after = minOf(repeat.after * 4, SEED_MAX_REPEAT_SECS)
        }
    }

    /** The slots whose kind 478 repeat is pending, with when each is due (for diagnostics). */
    suspend fun accountPqSeedRepeats(): Map<HexKey, Long> =
        lock.withLock {
            val nostrId = trust().trustedNostrGroupId ?: return@withLock emptyMap()
            seedRepeats.filterKeys { it.first == nostrId }.map { (k, v) -> k.second to v.due }.toMap()
        }

    private fun refuseSeed(reason: SeedRefusal) {
        lastSeedRefusal = reason
        Log.d(TAG) { "kind 478 refused: ${reason.code}" }
    }

    /**
     * A kind 478 from [sender] (its leaf's slot in the epoch it was sent in). Taken only when it is
     * addressed here, the device group is post-quantum, this device has a linker, the sender is that
     * linker, and the seed derives the `0x8011` key the linker's leaf carries now. Then the seed is
     * stored first ([AccountPqIdentity.replaceSeed]), and every proof, KeyPackage and leaf under the
     * old key is stale: [MarmotManager] replaces them, state-driven, so a crash in between finishes
     * on the next start. Anything else is dropped with its reason code; the linker repeats.
     */
    private suspend fun onAccountPqSeed(
        sender: HexKey,
        event: Event,
        roster: DeviceRosterV1,
        now: Long,
    ) {
        if (event.tags.isNotEmpty()) return refuseSeed(SeedRefusal.TAGGED)
        val transfer = AccountPqSeedTransfer.parse(event.content) ?: return refuseSeed(SeedRefusal.MALFORMED)
        try {
            if (transfer.to != ownSlot) return
            if (!isPostQuantumDeviceGroup()) return refuseSeed(SeedRefusal.CLASSICAL_DEVICE_GROUP)
            val linker = roster.device(ownSlot)?.linkedBy ?: return refuseSeed(SeedRefusal.FOUNDER_TAKES_NO_SEED)
            if (linker == ownSlot || roster.device(linker) == null) return refuseSeed(SeedRefusal.UNKNOWN_SIBLING)
            if (sender != linker) return refuseSeed(SeedRefusal.SENDER_NOT_LINKER)
            val key = MlDsa44.keyPairFromSeed(transfer.seed).publicKey
            if (deviceGroupLeafPqKeys()[linker]?.contentEquals(key) != true) return refuseSeed(SeedRefusal.KEY_MISMATCH)
            val m = manager ?: return
            val identity = m.pqIdentity ?: return
            val ownKey = ownPqKeyOrNull() ?: return refuseSeed(SeedRefusal.STORE_UNAVAILABLE)
            if (ownKey.contentEquals(key)) return
            try {
                identity.replaceSeed(transfer.seed)
            } catch (e: AccountPqSeedUnavailableException) {
                return refuseSeed(SeedRefusal.STORE_UNAVAILABLE)
            }
            Log.i(TAG) { "took the account's post-quantum key from the linking device ${linker.take(8)}" }
            m.onAccountPqKeyAdopted(now)
        } finally {
            transfer.wipe()
        }
    }

    /**
     * MDK's `account_pq_seed_hold_until`: while this newly linked device's linker carries another
     * `0x8011` key than this device's, up to [SEED_HOLD_SECS] after its `linked_at`, it issues no
     * private KeyPackage, so its linker cannot add it to chats under a key that pinning peers would
     * see change. Null when no hold applies.
     */
    suspend fun accountPqSeedHoldUntil(now: Long): Long? {
        val roster = roster() ?: return null
        val entry = roster.device(ownSlot) ?: return null
        val linker = entry.linkedBy ?: return null
        val until = entry.linkedAt + SEED_HOLD_SECS
        if (now >= until || !isPostQuantumDeviceGroup()) return null
        val ownKey = ownPqKeyOrNull() ?: return null
        val linkerKey = deviceGroupLeafPqKeys()[linker] ?: return null
        return if (linkerKey.contentEquals(ownKey)) null else until
    }

    /** Where this device's post-quantum key stands among its linked devices, for a screen or `amy`. */
    class AccountPqSeedStatus(
        /** The trusted device group runs a post-quantum ciphersuite. */
        val postQuantum: Boolean,
        /** This device's roster entry names a linker (null: it founded the device group, or none is trusted). */
        val linker: HexKey?,
        /** The linker still has a leaf in the device group. */
        val linkerPresent: Boolean,
        /** This device's key equals its linker's leaf key (it took the account's key). */
        val sharedByLinker: Boolean,
        /** [holdsAccountKey]: this device passes its key to the devices it links. */
        val holdsAccountKey: Boolean,
        /** Until when this device holds back private KeyPackages waiting for its linker's seed. */
        val holdUntil: Long?,
        /** The SHA-256 of each tagged leaf's verified `0x8011` key, by slot (null for none). */
        val leafKeyHashes: Map<HexKey, HexKey?>,
        /** The slots with a kind 478 repeat pending. */
        val pendingSends: List<HexKey>,
    )

    /** [AccountPqSeedStatus] now; null without a trusted device group this device is in. */
    suspend fun accountPqSeedStatus(now: Long): AccountPqSeedStatus? {
        val t = trust()
        val nostrId = t.trustedNostrGroupId?.takeIf { !t.unlinked } ?: return null
        val group = groupManager.getGroup(nostrId)?.takeIf { it.isLocalMember() } ?: return null
        val roster = DeviceRosterRules.rosterOf(group.view().extensions) ?: return null
        val leaves = deviceGroupLeafPqKeys()
        val ownKey = ownPqKeyOrNull()
        val linker = roster.device(ownSlot)?.linkedBy
        val linkerKey = linker?.let { leaves[it] }
        return AccountPqSeedStatus(
            postQuantum = group.cipherSuite.isPostQuantum,
            linker = linker,
            linkerPresent = linker != null && roster.device(linker) != null && linker in leaves,
            sharedByLinker = ownKey != null && linkerKey != null && linkerKey.contentEquals(ownKey),
            holdsAccountKey = ownKey != null && group.cipherSuite.isPostQuantum && holdsAccountKey(leaves, ownKey, roster),
            holdUntil = accountPqSeedHoldUntil(now),
            leafKeyHashes = leaves.mapValues { (_, k) -> k?.let { AccountIdentityProofV3.pqPubKeyHash(it).toHexKey() } },
            pendingSends = accountPqSeedRepeats().keys.sorted(),
        )
    }

    // =================================================================================================

    private fun withTag(
        leafExtensions: List<Extension>,
        tag: DeviceTagV1,
    ): List<Extension> {
        val dictionary = AppDataDictionary.fromExtensionsOrEmpty(leafExtensions).with(DeviceTagV1.COMPONENT_ID, tag.encode())
        return leafExtensions.filterNot { it.extensionType == AppDataDictionary.EXTENSION_TYPE } + dictionary.toExtension()
    }

    companion object {
        /**
         * `device-group.md` "Post-link chat inventory", marmot#527: a chat that already holds the new device
         * is listed, even one its Add filled to the last account leaf; otherwise it is closed (takes no
         * same-account Add of any device) when it does not require `0x800d`, names no relay a sibling
         * Welcome can carry, or already holds `max_leaves_per_account` of the account's leaves. Every other
         * chat is listed: a wait for a Commit or for private stock keeps it pending, not closed.
         */
        fun inventoryPlace(
            requiresAccountDevices: Boolean,
            siblingWelcomeRelays: Int,
            accountLeaves: Int,
            holdsNewDevice: Boolean,
        ): InventoryPlace =
            when {
                holdsNewDevice -> InventoryPlace.LISTED
                !requiresAccountDevices || siblingWelcomeRelays == 0 || accountLeaves >= AccountDevicesV1.MAX_LEAVES_PER_ACCOUNT -> InventoryPlace.CLOSED
                else -> InventoryPlace.LISTED
            }

        private const val TAG = "MarmotDeviceGroup"

        /** How long a new device waits for its link's Welcome after its Confirm. */
        const val LINK_WAIT_SECS = 600L

        /** How long the approver waits for the new device's first Commit after `linked_at`. */
        const val FIRST_COMMIT_DEADLINE_SECS = 3600L

        /** "Issuing": top up below 5, to 10; keep at most 300 per sibling. */
        const val STOCK_LOW = 5
        const val STOCK_TARGET = 10
        const val MAX_PRIVATE_PER_SIBLING = 300

        private const val MAX_ANSWERED = 512

        const val BROADCAST_INTERVAL_SECS = 24 * 3600L
        const val REQUEST_ANSWER_INTERVAL_SECS = 3600L

        /** A sibling Welcome is due again once its target ran this long after the carrier went out. */
        const val REPAIR_AFTER_SECS = 600L

        const val INACTIVE_AFTER_SECS = 30 * 24 * 3600L
        const val REMOVE_INACTIVE_AFTER_SECS = 90 * 24 * 3600L

        /** Epochs whose sender claims are kept for late app events, as many as past epochs are retained. */
        private const val EPOCH_CLAIMS_KEPT = 16

        /** Version 1 inventory senders use at most a seven-day report lifetime. */
        const val INVENTORY_LIFETIME_SECS = 7 * 24 * 3600L

        /** A device sends at most this many deliveries for one history: its newest bundles. */
        const val MAX_HISTORY_BUNDLES = 8

        /** Deliveries a device keeps while it waits for their chat or blob. */
        const val MAX_KEPT_DELIVERIES = 256

        /** The plaintext bound of a bundle sent through Blossom: the longest a bundle may be. */
        const val BLOSSOM_BUNDLE_MAX_PLAINTEXT = HistoryBundles.MAX_BYTES

        /** `rename_id`s kept per edit, written and replaced each; the newest stay. */
        const val MAX_KEPT_RENAME_IDS = 16

        /** Imported attachment keys kept; the oldest go first. */
        const val MAX_ATTACHMENT_KEYS = 8192

        /** The longest bundle's ciphertext: 8 MiB and its 16-byte tag. */
        const val MAX_BUNDLE_CIPHERTEXT = HistoryBundles.MAX_BYTES + 16

        /** A `removed` record lasts this long after its `rejected_at`. */
        const val REMOVED_RECORD_SECS = 30 * 24 * 3600L

        /** How far ahead a removed device's clock may run, for the removed-slot sign-in cutoff. */
        const val DIRECTORY_SKEW_SECS = 600L

        /** A kind 478 is sent again this long after the first send (MDK `REPEAT_SECS`). */
        const val SEED_REPEAT_SECS = 3600L

        /** The longest wait between kind 478 repeats (MDK `MAX_REPEAT_SECS`). */
        const val SEED_MAX_REPEAT_SECS = 24 * 3600L

        /** How long after `linked_at` a linked device waits for its linker's seed (MDK `SEED_HOLD_SECS`). */
        const val SEED_HOLD_SECS = 3600L
    }
}
