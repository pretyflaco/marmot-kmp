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

import com.vitorpamplona.crypto.mldsa.MlDsaKeyPair
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.GroupEventResult
import com.vitorpamplona.marmot.MarmotInboundProcessor
import com.vitorpamplona.marmot.MarmotIngestDedupStore
import com.vitorpamplona.marmot.MarmotOutboundProcessor
import com.vitorpamplona.marmot.MarmotSubscriptionManager
import com.vitorpamplona.marmot.MarmotWelcomeSender
import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.WelcomeDelivery
import com.vitorpamplona.marmot.WelcomeResult
import com.vitorpamplona.marmot.appComponents.AccountDevicesV1
import com.vitorpamplona.marmot.appComponents.AdminPolicyV1
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.ComponentReceiverRules
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.EncryptedMediaPolicyV2
import com.vitorpamplona.marmot.appComponents.EncryptedMediaReferenceV2
import com.vitorpamplona.marmot.appComponents.EncryptedMediaV2
import com.vitorpamplona.marmot.appComponents.EncryptedMediaV2Cipher
import com.vitorpamplona.marmot.appComponents.GroupAvatarUrlV1
import com.vitorpamplona.marmot.appComponents.GroupBlossomImageV1
import com.vitorpamplona.marmot.appComponents.GroupLifecycleV1
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.MarmotGroupState
import com.vitorpamplona.marmot.appComponents.MarmotProtocolProfile
import com.vitorpamplona.marmot.appComponents.MessageRetentionV1
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV2
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV3
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqIdentity
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountPqSeedUnavailableException
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyPins
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyUnconfirmedException
import com.vitorpamplona.marmot.client.MarmotGroupImage
import com.vitorpamplona.marmot.features.accountSync.HistoryEvent
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupConfig
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupKinds
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupManager
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobLedger
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobRecord
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobs
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeLocator
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
import com.vitorpamplona.marmot.features.ratchetTreeReference.WelcomeInspection
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAdminDeletion
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAgentItem
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAgentRequest
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAgentVersions
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotGroupSnapshot
import com.vitorpamplona.marmot.foundation.appEvents.MarmotMessageEdit
import com.vitorpamplona.marmot.foundation.appEvents.MarmotReport
import com.vitorpamplona.marmot.foundation.appEvents.MarmotReportDismissal
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemRowDiff
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.groups.MarmotEpochMovedException
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.groups.MarmotGroupReInitializedException
import com.vitorpamplona.marmot.groups.MarmotMessageStore
import com.vitorpamplona.marmot.groups.MlsGroupManager
import com.vitorpamplona.marmot.groups.MlsGroupStateStore
import com.vitorpamplona.marmot.groups.currentGroupState
import com.vitorpamplona.marmot.groups.currentMarmotData
import com.vitorpamplona.marmot.groups.selfRemoveSenders
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageBundleStore
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageRotationManager
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageSlots
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip00KeyPackages.buildCurrentProfileFrom
import com.vitorpamplona.marmot.mip01Groups.MarmotGroupData
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.marmot.mip03GroupMessages.GroupEventEncryption
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.marmot.protocolCore.LocalOutboundGate
import com.vitorpamplona.marmot.protocolCore.MarmotPublishGate
import com.vitorpamplona.marmot.protocolCore.MarmotPublishObligation
import com.vitorpamplona.marmot.protocolCore.MarmotPublishObligationStore
import com.vitorpamplona.marmot.protocolCore.PublishOutcome
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.mls.messages.CommitResult
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.PublishedKeyPackage
import com.vitorpamplona.quartz.marmot.mip02Welcome.WelcomeEvent
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.TagArray
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.RelayUrlNormalizer
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip01Core.tags.events.taggedEventIds
import com.vitorpamplona.quartz.nip01Core.tags.people.PTag
import com.vitorpamplona.quartz.nip01Core.tags.people.pTags
import com.vitorpamplona.quartz.nip09Deletions.DeletionRequestEvent
import com.vitorpamplona.quartz.nip18Reposts.quotes.QEventTag
import com.vitorpamplona.quartz.nip18Reposts.quotes.quote
import com.vitorpamplona.quartz.nip30CustomEmoji.EmojiUrlTag
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.nipC7Chats.ChatEvent
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import com.vitorpamplona.quartz.utils.concurrent.PlatformLock
import com.vitorpamplona.quartz.utils.concurrent.withLock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

/**
 * Central coordinator for Marmot MLS group messaging.
 *
 * Holds all Marmot components and provides high-level operations for:
 * - Group lifecycle (create, join, leave)
 * - Message sending and receiving
 * - KeyPackage management and rotation
 * - Subscription filter coordination
 *
 * Initialized during Account startup; all methods should be called
 * from the Account's coroutine scope.
 */
class MarmotManager(
    val signer: NostrSigner,
    store: MlsGroupStateStore,
    val messageStore: MarmotMessageStore? = null,
    val keyPackageStore: KeyPackageBundleStore? = null,
    /**
     * How this client publishes group-state changes and learns whether they
     * were accepted.
     *
     * Publish-before-apply (`protocol-core/publish-lifecycle.md`) needs an
     * acknowledgement, so the manager owns the publish rather than handing
     * bytes to a caller that may or may not report back. The default refuses
     * every obligation: a client that never configures one can read a group
     * but can never advance its state, which is the safe direction to fail.
     */
    val publisher: MarmotPublisher = MarmotPublisher { _, _ -> false },
    publishObligationStore: MarmotPublishObligationStore? = null,
    /**
     * Durable "already decided" markers for inbound events.
     *
     * Null means every backdated gift wrap is re-unwrapped and re-decided on
     * every sync, forever — correct, but it costs a full NIP-59 double
     * decryption per wrap per sync and keeps the relay busy re-serving them.
     */
    private val ingestDedupStore: MarmotIngestDedupStore? = null,
    /**
     * Scope used to carry an open convergence pass to its cutoff.
     *
     * A group that goes quiet mid-pass has no inbound traffic to tick it, so
     * something has to. When null the client MUST drive
     * [driveConvergenceToSettlement] itself, or a fork will sit unresolved
     * until the next message happens to arrive.
     */
    private val scope: CoroutineScope? = null,
    /**
     * The component ids this client supports, advertised in every leaf and
     * KeyPackage it makes. Defaults to [CurrentProfileGroupFactory.SUPPORTED_COMPONENTS];
     * the conformance runner passes fewer to play an older client.
     */
    supportedComponents: List<Int> = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
    /**
     * The device-group switch. Null (the default) keeps device groups off: no KeyPackage or leaf
     * advertises `0x800e`/`0x800f`, and every device-group app event is ignored. A config turns
     * them on: [deviceGroups] runs linking, private KeyPackages and sibling Welcomes, and every
     * KeyPackage and leaf advertises both components and carries this device's tag once it can.
     */
    val deviceGroupConfig: MarmotDeviceGroupConfig? = null,
) {
    /** The 2.4 constructor, kept so code compiled against it still links. */
    @Deprecated("Use the constructor with deviceGroupConfig. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    constructor(
        signer: NostrSigner,
        store: MlsGroupStateStore,
        messageStore: MarmotMessageStore?,
        keyPackageStore: KeyPackageBundleStore?,
        publisher: MarmotPublisher,
        publishObligationStore: MarmotPublishObligationStore?,
        ingestDedupStore: MarmotIngestDedupStore?,
        scope: CoroutineScope?,
        supportedComponents: List<Int>,
    ) : this(signer, store, messageStore, keyPackageStore, publisher, publishObligationStore, ingestDedupStore, scope, supportedComponents, null)

    /** The component ids this client's leaves advertise: [deviceGroupConfig] adds `0x800e`/`0x800f`. */
    val supportedComponents: List<Int> =
        if (deviceGroupConfig == null) supportedComponents else (supportedComponents + CurrentProfileGroupFactory.DEVICE_GROUP_SUPPORTED_COMPONENTS).distinct()

    /** The 2.x constructor, kept so code compiled against it still links. */
    @Deprecated("Use the constructor with supportedComponents. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    constructor(
        signer: NostrSigner,
        store: MlsGroupStateStore,
        messageStore: MarmotMessageStore? = null,
        keyPackageStore: KeyPackageBundleStore? = null,
        publisher: MarmotPublisher = MarmotPublisher { _, _ -> false },
        publishObligationStore: MarmotPublishObligationStore? = null,
        ingestDedupStore: MarmotIngestDedupStore? = null,
        scope: CoroutineScope? = null,
    ) : this(signer, store, messageStore, keyPackageStore, publisher, publishObligationStore, ingestDedupStore, scope, CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)

    val groupManager = MlsGroupManager(store, this.supportedComponents)
    val keyPackageRotationManager = KeyPackageRotationManager(keyPackageStore, this.supportedComponents)

    /**
     * The MLS ciphersuite ids this client runs, `0x0001` first and always present
     * (`foundation/key-packages.md`, "Devices and publication slots"). Only `0x0001` by default;
     * adding the post-quantum `0x0020` makes every KeyPackage and refreshed leaf list it,
     * [replaceStaleKeyPackages] publish a `0x0020` KeyPackage into its derived secondary slot, and
     * [foundingCiphersuite] found groups on it when every invitee runs it. Set it before the first
     * KeyPackage is published; a suite the engine cannot run is refused.
     */
    var supportedCiphersuites: List<Int> = listOf(MlsCiphersuite.DEFAULT.id)
        set(value) {
            val suites = (listOf(MlsCiphersuite.DEFAULT.id) + value).distinct()
            for (id in suites) {
                require(MlsCiphersuite.fromId(id)?.engine != null) { "ciphersuite 0x${id.toString(16).padStart(4, '0')} is not one this client runs" }
            }
            field = suites
            groupManager.supportedCiphersuites = suites
            keyPackageRotationManager.supportedCiphersuites = suites
        }
    val subscriptionManager = MarmotSubscriptionManager(signer.pubKey)
    val inboundProcessor = MarmotInboundProcessor(groupManager, keyPackageRotationManager)
    val outboundProcessor = MarmotOutboundProcessor(groupManager)
    val welcomeSender = MarmotWelcomeSender(signer)

    /**
     * Ratchet trees by reference (`features/ratchet-tree-reference.md`): where this client stores the
     * encrypted tree of a Welcome it sends and fetches the one a Welcome names. Null (the default) keeps
     * every Welcome inline, refuses a Welcome that names a tree, and keeps the `0xf2e1` marker off this
     * client's KeyPackages; set it before the first KeyPackage is published.
     */
    var ratchetTreeBlobs: RatchetTreeBlobs? = null
        set(value) {
            field = value
            inboundProcessor.ratchetTreeBlobs = value
            keyPackageRotationManager.advertiseRatchetTreeReference = value != null
        }

    /**
     * The tree blobs this device uploaded and keeps available ("Availability and lifetime"): each with
     * its own ephemeral key, so [maintainRatchetTreeBlobs] can upload it again where it was lost and
     * delete it after its 30 days. Null keeps no record: blobs are left to expire on their hosts.
     */
    var ratchetTreeBlobLedger: RatchetTreeBlobLedger? = null

    /**
     * One pass over [ratchetTreeBlobLedger] at [now]: delete every blob past its deadline from every
     * endpoint, and store again, byte for byte, one an endpoint lost. Null without blobs or a ledger.
     * An app runs it periodically; it never deletes a blob early because its invitees joined.
     */
    suspend fun maintainRatchetTreeBlobs(now: Long = TimeUtils.now()): RatchetTreeBlobLedger.Maintenance? {
        val blobs = ratchetTreeBlobs ?: return null
        return ratchetTreeBlobLedger?.maintain(blobs, now)
    }

    /** When an invite sends its tree by reference, given [ratchetTreeBlobs]. */
    @Volatile
    var ratchetTreeSendPolicy: RatchetTreeSendPolicy = RatchetTreeSendPolicy.WHEN_LARGE

    /** Device groups, when [deviceGroupConfig] turns them on. Call its `start()` once at launch. */
    val deviceGroups: MarmotDeviceGroupManager? = deviceGroupConfig?.let { MarmotDeviceGroupManager(this, it) }

    /**
     * Called for every kind:1210 row this client DERIVES, so a front end can
     * surface it in the conversation as it happens.
     *
     * Only derived rows come through here, and that is the point. A 1210 that
     * arrives over the wire is an assertion by its sender — see
     * [syncGroupSystemRows] — so a renderer that took its `actor`/`subject`
     * from the payload would let any member forge an attributed history row.
     * These rows are diffed from MLS-authenticated state instead, which is why
     * they are safe to attribute.
     */
    var onSystemRowDerived: ((nostrGroupId: HexKey, row: Event) -> Unit)? = null

    val publishGate =
        publishObligationStore?.let { MarmotPublishGate(groupManager, it) }
            ?: MarmotPublishGate(groupManager)

    /**
     * Restore all Marmot state from persistent storage.
     * Call once during Account initialization.
     */
    private val desync = MarmotDesyncDetector()

    suspend fun restoreAll() {
        Log.d("MarmotManager") { "restoreAll(): begin for ${signer.pubKey.take(8)}…" }
        try {
            peerPqKeyPins?.restore()
            groupManager.restoreAll()
            val activeIds = groupManager.activeGroupIds()
            // Register restored groups with a seeded `since` BEFORE
            // syncWithGroupManager fills in default (since = null) entries,
            // so even the first filter set sent to relays skips the
            // already-processed kind:445 backlog.
            newestStoredMessageTimes(activeIds).forEach { (groupId, newest) ->
                // The newest event this group decrypted before the restart is where "behind"
                // starts counting (see MarmotDesyncDetector).
                desync.seed(groupId, newest)
                if (newest > GROUP_EVENT_REFETCH_OVERLAP_SEC) {
                    subscriptionManager.subscribeGroup(groupId, newest - GROUP_EVENT_REFETCH_OVERLAP_SEC)
                }
            }
            subscriptionManager.syncWithGroupManager(activeIds)
            // Seed convergence with each restored state. A commit that arrives
            // before this has no retained parent, so a fork right after a
            // restart would be invisible.
            activeIds.forEach { inboundProcessor.trackGroup(it) }
            // An interruption does not resolve a publish obligation. Anything
            // still unresolved keeps its group in PendingPublish until it is
            // retried byte-identically and acknowledged — generating a
            // replacement commit instead would fork us at our own epoch.
            publishGate.restore()
            // Also restore previously-published KeyPackage bundles so that
            // Welcomes referencing them remain processable across restarts.
            keyPackageRotationManager.restoreFromStore()
            ingestDedupStore?.loadOwnEchoes()?.let { echoes ->
                terminallyIngestedMutex.withLock { echoes.forEach { addOwnEcho(it) } }
            }
            ingestDedupStore?.loadAll()?.let { marks ->
                terminallyIngestedMutex.withLock { terminallyIngested.addAll(marks) }
                val created = activeIds.filter { createdLocallyMarker(it) in marks }
                createdLocallyLock.withLock { createdLocally.addAll(created) }
            }
            retryPendingPublishObligations()
            // Welcomes held for a post-quantum key confirmation before the restart, for the screen.
            restoreHeldWelcomes()
            Log.d("MarmotManager") { "restoreAll(): done, ${activeIds.size} groups: $activeIds" }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.e("MarmotManager", "Failed to restore Marmot state", e)
        }
    }

    /**
     * Event ids this client has terminally decided about — see
     * [MarmotIngestDedupStore]. Loaded once in [restoreAll]; the in-memory set
     * is the hot path, the store only makes it survive a restart.
     */
    private val terminallyIngested = mutableSetOf<HexKey>()
    private val terminallyIngestedMutex = Mutex()

    /**
     * Ids of the kind:445 this device sent, newest last, bounded to
     * [MarmotIngestDedupStore.OWN_ECHO_LIMIT]: one per sent message, so never in [terminallyIngested],
     * which grows for the life of the process.
     */
    private val ownEchoes = LinkedHashSet<HexKey>()

    // Groups this device created. Holding leaf 0 is not proof: a commit that removes leaf 0
    // and adds someone in the same epoch places the invitee there, which let a crafted
    // invite skip New Requests. So creation leaves a durable marker, stored with the ingest
    // markers (hashed, so it cannot collide with an event id) and read back on restore.
    private val createdLocally = mutableSetOf<HexKey>()
    private val createdLocallyLock = PlatformLock()

    private fun createdLocallyMarker(nostrGroupId: HexKey): HexKey = sha256("amethyst:marmot:created-locally:$nostrGroupId".encodeToByteArray()).toHexKey()

    private suspend fun markCreatedLocally(nostrGroupId: HexKey) {
        createdLocallyLock.withLock { createdLocally.add(nostrGroupId) }
        markTerminallyIngested(createdLocallyMarker(nostrGroupId))
    }

    /** Whether this device created [nostrGroupId]. */
    fun isCreatedLocally(nostrGroupId: HexKey): Boolean = createdLocallyLock.withLock { nostrGroupId in createdLocally }

    suspend fun isTerminallyIngested(eventId: HexKey): Boolean = terminallyIngestedMutex.withLock { eventId in terminallyIngested }

    suspend fun markTerminallyIngested(eventId: HexKey) {
        val added = terminallyIngestedMutex.withLock { terminallyIngested.add(eventId) }
        if (added) {
            try {
                ingestDedupStore?.mark(eventId)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                // A marker we failed to persist costs a re-decision next
                // launch; it never costs correctness, so it is not worth
                // failing the ingest over.
                Log.w("MarmotManager", "could not persist ingest marker for ${eventId.take(8)}: ${e.message}", e)
            }
        }
    }

    /**
     * Write the receive state of every group whose ratchets moved since it was last written.
     *
     * Opening an application message moves a receive ratchet and deletes the key it used, and
     * the group is written only every [MlsGroupManager.RECEIVED_PERSIST_BATCH] opened messages:
     * until this runs, a restart opens those messages again and their keys stay on disk. A front
     * end calls it after each batch of live events ([MarmotReceiver.flush]) and when the app goes
     * to the background; [MarmotSyncPolicy] calls it after every catch-up. A group whose write
     * fails is logged and left for the next call; the others are still written.
     */
    suspend fun flushReceivedState() = groupManager.flushReceivedState()

    /**
     * Re-emit every publish obligation a previous run left unresolved.
     *
     * The bytes are republished VERBATIM — the same signed kind-445, to the
     * same recipient scope. That is the whole reason the obligation stores
     * them rather than storing "there was a commit": a replacement commit for
     * the same epoch is a fork against every peer that accepted the first one,
     * and a peer that already has this event simply deduplicates it.
     *
     * A retry that still fails leaves the group in `PendingPublish`, which is
     * the safe direction: it blocks new local commits until the group actually
     * knows what happened to this one.
     */
    suspend fun retryPendingPublishObligations(onlyGroupId: HexKey? = null) {
        val pending = publishGate.allPending().filter { onlyGroupId == null || it.groupId == onlyGroupId }
        if (pending.isEmpty()) return
        Log.d("MarmotManager") { "retryPendingPublishObligations(): ${pending.size} unresolved" }
        for (obligation in pending) {
            val event =
                try {
                    Event.fromJson(obligation.outboundBytes.decodeToString())
                } catch (e: Exception) {
                    // A record we cannot decode can never be republished, and
                    // holding the group in PendingPublish forever helps nobody.
                    Log.w("MarmotManager", "unreadable publish obligation ${obligation.obligationId}: ${e.message}", e)
                    publishGate.resolve(obligation.obligationId, PublishOutcome.FAILED)
                    continue
                }
            val relays = obligation.recipientScope.mapNotNull { RelayUrlNormalizer.normalizeOrNull(it) }.toSet()
            val confirmed =
                if (relays.isEmpty()) {
                    false
                } else {
                    try {
                        publisher.publish(event, relays)
                    } catch (e: Exception) {
                        Log.w("MarmotManager", "publish retry failed for ${obligation.groupId}: ${e.message}", e)
                        false
                    }
                }
            val state =
                if (confirmed) {
                    confirmObligation(obligation, event)
                } else {
                    publishGate.resolve(obligation.obligationId, PublishOutcome.UNKNOWN)
                }
            Log.d("MarmotManager") {
                "retryPendingPublishObligations(): ${obligation.groupId.take(8)}… " +
                    "confirmed=$confirmed lifecycle=$state"
            }
        }
    }

    /**
     * Make a confirmed obligation's commit canonical, with every follow-up
     * [commitAndPublish] owes a commit a relay acknowledged.
     *
     * Resolving the obligation alone installs the state and no more: the
     * relay's echo of THIS event would not be marked processed, so the inbound
     * pipeline would meet an unknown kind:445 at an epoch we had already merged
     * and open a convergence pass against ourselves.
     */
    private suspend fun confirmObligation(
        obligation: MarmotPublishObligation,
        event: Event,
    ): GroupLifecycleState {
        val framedCommit = framedCommitOf(obligation, event)
        var movedOn = false
        var offered: GroupEventResult? = null
        val state =
            inboundProcessor.withGroupIngestLock(obligation.groupId) {
                val resolved = publishGate.resolve(obligation.obligationId, PublishOutcome.CONFIRMED)
                // The group moved on before the confirmation (see [commitAndPublish]): ours competes.
                if (!isCurrentState(obligation.groupId, obligation.pendingState)) {
                    movedOn = true
                    if (framedCommit != null) {
                        offered =
                            inboundProcessor.offerOwnCommitLocked(
                                obligation.groupId,
                                framedCommit,
                                obligation.priorState.groupContext.epoch,
                                obligation.pendingState,
                            )
                    }
                } else if (framedCommit != null) {
                    inboundProcessor.markMessageProcessed(sha256(framedCommit).toHexKey(), obligation.groupId)
                    inboundProcessor.recordLocalCommitLocked(
                        groupId = obligation.groupId,
                        framedCommitBytes = framedCommit,
                        sourceEpoch = obligation.priorState.groupContext.epoch,
                        preState = obligation.priorState,
                    )
                }
                resolved
            }
        if (movedOn) {
            val result = offered ?: if (event is GroupEvent) inboundProcessor.processGroupEvent(event) else null
            if (result is GroupEventResult.CommitPending) startConvergenceSettler()
            return state
        }
        recordRetentionForCurrentEpoch(obligation.groupId)
        syncGroupSystemRows(obligation.groupId, actor = signer.pubKey, leavers = selfRemoveSenders(obligation.priorState))
        return state
    }

    /**
     * The relay's copy of one of our own unconfirmed commits, or null.
     *
     * A relay only echoes what it stored, so seeing our pending kind:445 come
     * back is the acceptance whose OK never arrived (a timeout, a dropped
     * socket, a slow Tor circuit). It must confirm the obligation. Handed to
     * the inbound pipeline instead, it reads as a peer's commit whose sender is
     * our own leaf; a committer never encrypts the path secret to itself, so it
     * fails ("no ciphertext for us") while every peer applies it, and the group
     * forks with us one epoch behind.
     */
    private suspend fun pendingObligationEchoed(groupEvent: GroupEvent): MarmotPublishObligation? {
        val groupId = groupEvent.groupId() ?: return null
        return publishGate.pendingFor(groupId).firstOrNull { obligation ->
            try {
                Event.fromJson(obligation.outboundBytes.decodeToString()).id == groupEvent.id
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                false
            }
        }
    }

    /**
     * Recover the framed MLS commit from a stored obligation.
     *
     * The obligation keeps the signed kind:445 and the PRE-commit state, not
     * the commit bytes — but that is enough, because the outer envelope was
     * sealed under the pre-commit exporter secret and the pre-commit state
     * derives it. Storing the commit bytes as well would say the same thing
     * twice and change a persisted record's layout for it.
     *
     * Null when the envelope cannot be opened, which should not happen for our
     * own event: the caller then skips the dedup and fork-window bookkeeping
     * rather than guessing at an id.
     */
    private fun framedCommitOf(
        obligation: MarmotPublishObligation,
        event: Event,
    ): ByteArray? =
        try {
            val preCommitKey =
                MarmotGroupPolicy.commitExporter.let { exporter ->
                    MlsGroup
                        .restore(obligation.priorState, MarmotGroupPolicy)
                        .exporterSecret(exporter.label, exporter.context, exporter.length)
                }
            GroupEventEncryption.decrypt(event.content, preCommitKey)
        } catch (e: Exception) {
            Log.w(
                "MarmotManager",
                "could not reopen retried commit for ${obligation.groupId.take(8)}: ${e.message}",
                e,
            )
            null
        }

    /**
     * Computes a per-group kind:445 subscription `since` from the newest
     * persisted decrypted message of each group.
     *
     * Subscription state does not survive a restart, and the receive ratchets
     * are written only every few messages
     * ([MlsGroupManager.flushReceivedState]). Without a `since`, every restart
     * re-downloads the group's full kind:445 backlog, and a rewound ratchet
     * re-decrypts recent application messages as if they had just arrived.
     *
     * The newest time comes from [MarmotMessageStore.newestMessageCreatedAt],
     * which a store answers without reading its whole log.
     *
     * [GROUP_EVENT_REFETCH_OVERLAP_SEC] of overlap is kept so late or
     * out-of-order events published shortly before the newest stored message
     * are still fetched; replays inside the window are deduplicated by the
     * message store and by note identity in the chatroom.
     */
    private suspend fun newestStoredMessageTimes(groupIds: Set<HexKey>): Map<HexKey, Long> {
        if (messageStore == null) return emptyMap()
        val result = mutableMapOf<HexKey, Long>()
        for (groupId in groupIds) {
            val newestStored =
                try {
                    messageStore.newestMessageCreatedAt(groupId)
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    Log.w("MarmotManager", "Failed to read the newest persisted message of $groupId", e)
                    null
                } ?: continue
            // Clamp at wall-clock now: inner createdAt is sender-controlled,
            // and a single future-dated message must not push `since` past
            // the present — that would skip genuinely new events on every
            // restart until a fresher message arrives.
            result[groupId] = minOf(newestStored, TimeUtils.now())
        }
        return result
    }

    // --- Inbound Processing ---

    /**
     * Process an inbound GroupEvent (kind:445).
     * Returns the inner event JSON if it was an application message.
     */
    suspend fun processGroupEvent(groupEvent: GroupEvent): GroupEventResult {
        pendingObligationEchoed(groupEvent)?.let { obligation ->
            confirmObligation(obligation, groupEvent)
            subscriptionManager.updateGroupSince(obligation.groupId, groupEvent.createdAt)
            return GroupEventResult.CommitProcessed(
                obligation.groupId,
                obligation.pendingState.groupContext.epoch,
                selfRemoveSenders(obligation.priorState),
            )
        }

        // Record the admin set of the epoch this event may close, BEFORE a
        // commit in it moves the group on: a kind-4891 from this epoch that
        // arrives late is authorized against exactly this set.
        groupEvent.groupId()?.let { captureEpochAdmins(it) }

        val result = inboundProcessor.processGroupEvent(groupEvent)

        if (result is GroupEventResult.ApplicationMessage) {
            result.innerEvent?.let { inner ->
                if (requiresSourceAuthority(inner.kind)) decideAdminAction(result.groupId, inner, result.epoch)
            }
        }

        // A fork just opened a bounded pass. Inbound traffic settles it
        // opportunistically, but the group may fall silent before its cutoff —
        // so start the carrier now, while we know a pass exists.
        if (result is GroupEventResult.CommitPending && result.forkDetected) {
            startConvergenceSettler()
        }

        // Update subscription timestamp
        when (result) {
            is GroupEventResult.ApplicationMessage -> {
                subscriptionManager.updateGroupSince(result.groupId, groupEvent.createdAt)
                desync.onDecrypted(result.groupId, groupEvent.createdAt)
            }

            is GroupEventResult.CommitProcessed -> {
                subscriptionManager.updateGroupSince(result.groupId, groupEvent.createdAt)
                desync.onDecrypted(result.groupId, groupEvent.createdAt)
            }

            is GroupEventResult.ProposalStaged -> {
                subscriptionManager.updateGroupSince(result.groupId, groupEvent.createdAt)
                desync.onDecrypted(result.groupId, groupEvent.createdAt)
            }

            is GroupEventResult.CommitPending,
            is GroupEventResult.Duplicate,
            is GroupEventResult.UndecryptableOuterLayer,
            is GroupEventResult.AppMessageOnCandidateBranch,
            is GroupEventResult.RefusedByLifecycle,
            -> {}

            is GroupEventResult.Error -> {
                val groupId = result.groupId
                if (groupId != null && result.message.startsWith(NO_CANONICAL_EPOCH_ERROR)) {
                    if (desync.onUndecryptable(groupId, groupEvent.id, groupEvent.createdAt)) {
                        Log.w("MarmotManager") { "group ${groupId.take(8)}… is out of sync: newer peer messages decrypt on no epoch here" }
                    }
                }
            }
        }

        return result
    }

    /** Whether the other members of [nostrGroupId] have moved on to epochs this device can't follow. */
    fun isOutOfSync(nostrGroupId: HexKey): Boolean = desync.isDesynced(nostrGroupId)

    /**
     * Drop this device's copy of a group it has fallen out of sync with, so it can be
     * invited back.
     *
     * A fork cannot be repaired from this side: the peers hold no copy of our epoch and
     * we cannot apply theirs, and an external join needs a GroupInfo nobody publishes.
     * What does work is the ordinary invite path. With the MLS state gone, a new Welcome
     * is not "already a member" and joins; an admin removes this member and adds it back.
     * Nothing is published: a SelfRemove at our stale epoch would decrypt for no one.
     * The decrypted history stays on disk, so it is back when the group is.
     */
    suspend fun resetOutOfSyncGroup(nostrGroupId: HexKey) {
        inboundProcessor.forgetGroup(nostrGroupId) {
            subscriptionManager.unsubscribeGroup(nostrGroupId)
            publishGate.forget(nostrGroupId)
            groupManager.removeGroupState(nostrGroupId)
            desync.forget(nostrGroupId)
        }
        Log.w("MarmotManager") { "reset out-of-sync group ${nostrGroupId.take(8)}…; waiting for a new Welcome" }
    }

    /**
     * Process a WelcomeEvent (kind:444) after NIP-59 unwrapping.
     * Returns the result including whether KeyPackage rotation is needed.
     */
    suspend fun processWelcome(
        welcomeEvent: WelcomeEvent,
        hintNostrGroupId: HexKey? = welcomeEvent.nostrGroupId(),
    ): WelcomeResult {
        // nostrGroupId is derived from the MLS GroupContext's NostrGroupData extension.
        // The h-tag value (hintNostrGroupId) is validated against the MLS content inside
        // inboundProcessor, so senders that omit the h-tag are handled transparently.
        val result = inboundProcessor.processWelcome(welcomeEvent, hintNostrGroupId)
        afterWelcome(result)
        return result
    }

    /**
     * Process a kind 442 post-quantum Welcome rumor (`MarmotPqWelcomeV1`) after NIP-59 unwrapping:
     * the inbound processor finds the local KeyPackage whose `0x8014` wrap key opens it.
     */
    suspend fun processPqWelcome(rumor: Event): WelcomeResult {
        val result = inboundProcessor.processPqWelcome(rumor, signer.pubKey)
        afterWelcome(result)
        return result
    }

    /**
     * Opens a kind 442 [rumor] without joining: the event id this device published the target
     * KeyPackage as (null when unknown) and the MLS Welcome inside. For a caller that routes a
     * Welcome by its KeyPackage (a device link reserves one) before joining. Null when it does not
     * open or is malformed.
     */
    suspend fun openPqWelcome(rumor: Event): Pair<HexKey?, ByteArray>? =
        inboundProcessor.pqWelcomeTarget(rumor, signer.pubKey).getOrNull()?.let { (bundle, payload) ->
            keyPackageRotationManager.eventIdForRef(bundle.keyPackage.reference()) to payload.mlsWelcome
        }

    private suspend fun afterWelcome(result: WelcomeResult) {
        if (result is WelcomeResult.Joined) {
            // Joined now: only what is sent from here on has to decrypt.
            desync.seed(result.nostrGroupId, TimeUtils.now())
            // An authenticated re-join is what clears a departure gate — the
            // rule `LocalOutboundGate.REMOVED` states, and `LEAVING` needs it
            // just as much: a member who left and was invited back holds a gate
            // raised against a membership that no longer exists. Nothing else
            // clears it, so without this the rejoined group is readable and
            // permanently unsendable, and the gate's durability makes that
            // survive every restart.
            publishGate.clearGate(result.nostrGroupId)
            subscriptionManager.subscribeGroup(result.nostrGroupId)
            deviceGroups?.onChatAdmitted(result.nostrGroupId, founded = false)
            Log.d("MarmotManager") { "Joined group ${result.nostrGroupId}" }
        }
    }

    // --- Outbound Operations ---

    /**
     * Build a GroupEvent for sending a message to a group.
     */
    suspend fun buildGroupMessage(
        nostrGroupId: HexKey,
        innerEvent: Event,
        /**
         * The epoch the message must go out in, when it carries media encrypted under that epoch's
         * key ([encryptMediaForSend], [mediaUploadKey]). A group that moved on throws
         * [MarmotEpochMovedException] instead of sending what no receiver could open.
         */
        expectedEpoch: Long? = null,
    ): OutboundGroupEvent {
        requireOutboundAllowed(nostrGroupId, "send a message")
        // Device-group app events go only to the account's own device group, which this client
        // does not run yet; every receiver ignores one anywhere else (`features/device-group.md`).
        require(!MarmotDeviceGroupKinds.isDeviceGroupKind(innerEvent.kind) || deviceGroups?.isTrustedDeviceGroup(nostrGroupId) == true) {
            "kind ${innerEvent.kind} is sent only in this device's device group"
        }
        val outbound = outboundProcessor.buildGroupEvent(nostrGroupId, innerEvent, expectedEpoch)
        rememberOwnGroupEvent(outbound)
        return outbound
    }

    /**
     * Our own application message is never ours to read back: the sender's ratchet generation
     * was spent encrypting it, so its relay echo decrypts on no epoch here. Unmarked, every echo
     * came back as a "decrypts on no canonical epoch" failure, logged as an error and counted
     * by [MarmotDesyncDetector] against a group that was fine, newer than the last message we
     * decrypted, so a member who only sent could see a healthy group flagged out of sync.
     *
     * Marked twice: by Marmot message id, for this process ([MarmotInboundProcessor] answers
     * [GroupEventResult.Duplicate]), and by the event's id in a bounded own-echo record
     * ([MarmotIngestDedupStore.markOwnEcho]), so a client that runs one command per process (`amy`)
     * skips the echo on its next sync. Not in the terminal ingest markers: one per sent message
     * crowded out the Welcome and created-locally markers an app keeps bounded. The signed event
     * is ours, so its id names exactly these bytes.
     */
    private suspend fun rememberOwnGroupEvent(outbound: OutboundGroupEvent) {
        inboundProcessor.markMessageProcessed(outbound.marmotMessageId, outbound.nostrGroupId)
        val id = outbound.signedEvent.id
        terminallyIngestedMutex.withLock { addOwnEcho(id) }
        try {
            ingestDedupStore?.markOwnEcho(id)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "could not persist the own-echo marker for ${id.take(8)}", e)
        }
    }

    /** Under [terminallyIngestedMutex]. */
    private fun addOwnEcho(eventId: HexKey) {
        ownEchoes.remove(eventId)
        ownEchoes.add(eventId)
        while (ownEchoes.size > MarmotIngestDedupStore.OWN_ECHO_LIMIT) ownEchoes.remove(ownEchoes.first())
    }

    /** Whether [eventId] is a kind:445 this device sent: see [rememberOwnGroupEvent]. */
    suspend fun isOwnEcho(eventId: HexKey): Boolean = terminallyIngestedMutex.withLock { eventId in ownEchoes }

    /**
     * Build a kind:9 chat-message GroupEvent from plain text. The inner
     * event is built as an UNSIGNED rumor per MIP-03 ("Inner events MUST
     * remain unsigned — this ensures leaked events cannot be published to
     * public relays"): the MLS sender authenticates via the LeafNode
     * credential + the `pubkey` ↔ sender-identity equality check, so
     * the inner Nostr signature is redundant, and leaving it in would
     * let a leaked plaintext be replayed as a valid public kind:9.
     *
     * Optionally persisted to the local decrypted-message log so
     * `loadStoredMessages` reflects our own outbound immediately
     * (without waiting for relay loopback).
     *
     * Platform callers that already maintain their own "own event" cache
     * (i.e. Amethyst's `LocalCache.justConsumeMyOwnEvent`) should pass
     * `persistOwn = false`. Headless callers (CLI) should leave it at
     * the default.
     *
     * [mentions] become p-tags on the inner kind:9 (users referenced via
     * `nostr:npub…`/`nostr:nprofile…` in [text]), mirroring how NIP-17
     * chat messages tag mentioned users. They stay inside the MLS
     * ciphertext — the outer kind:445 never carries member pubkeys.
     *
     * @return the signed kind:445 outer event together with the inner kind:9
     *   rumor id, so the caller can reference it for replies/reactions.
     */
    suspend fun buildTextMessage(
        nostrGroupId: HexKey,
        text: String,
        replyToEventId: HexKey? = null,
        replyToAuthorPubKey: HexKey? = null,
        persistOwn: Boolean = true,
        mentions: List<PTag> = emptyList(),
    ): TextMessageBundle {
        val innerEvent = buildTextRumor(text, replyToEventId, replyToAuthorPubKey, mentions)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /**
     * The inner kind:9 rumor alone, without touching MLS.
     *
     * This half costs nothing — no ratchet step, no group-state write, no disk
     * — while [buildGroupMessage] costs everything. A front end that shows the
     * message optimistically needs exactly this: the event the chat renders,
     * and its id, before any of the expensive work starts. It then hands the
     * rumor to its send path once, instead of building an outbound envelope it
     * would throw away (which would ratchet and persist the group for nothing).
     */
    suspend fun buildTextRumor(
        text: String,
        replyToEventId: HexKey? = null,
        replyToAuthorPubKey: HexKey? = null,
        mentions: List<PTag> = emptyList(),
    ): Event {
        val template =
            com.vitorpamplona.quartz.nip01Core.signers
                .eventTemplate<Event>(kind = 9, description = text) {
                    pTags(mentions)
                    if (replyToEventId != null) {
                        // Mirror ChatEvent.reply(): NIP-18 q-tag references the
                        // parent inner kind:9 by id (+ optional author, no
                        // relay hint — the inner rumor never hits a relay
                        // directly). Taking id+pubKey separately (rather than
                        // the full parent Event) lets the push-notification
                        // reply path produce a threaded reply from cold start,
                        // when LocalCache hasn't been re-hydrated yet.
                        quote(
                            QEventTag(
                                eventId = replyToEventId,
                                relayHint = null,
                                authorPubKeyHex = replyToAuthorPubKey,
                            ),
                        )
                    }
                }
        return RumorAssembler.assembleRumor<Event>(signer.pubKey, template)
    }

    /**
     * Build a kind:7 reaction inner event targeting another inner event in
     * the same group. Like [buildTextMessage], the inner event is an
     * unsigned rumor (MIP-03). The reaction uses NIP-25 conventions: content
     * is the emoji / `+` / `-`; e-tag + p-tag + k-tag reference the target.
     */
    suspend fun buildReactionMessage(
        nostrGroupId: HexKey,
        targetEvent: Event,
        reaction: String,
        persistOwn: Boolean = true,
    ): TextMessageBundle {
        val innerEvent = buildReactionRumor(targetEvent, reaction)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /** The inner kind:7 reaction rumor alone. See [buildTextRumor]. */
    suspend fun buildReactionRumor(
        targetEvent: Event,
        reaction: String,
    ): Event {
        val hint =
            com.vitorpamplona.quartz.nip01Core.hints
                .EventHintBundle(targetEvent)
        // A custom-emoji reaction (":name:url") carries its image in an emoji
        // tag, exactly as the public NIP-25 path builds it.
        val emojiUrl = if (reaction.startsWith(":")) EmojiUrlTag.decode(reaction) else null
        val template =
            if (emojiUrl != null) {
                com.vitorpamplona.quartz.nip25Reactions.ReactionEvent
                    .build(emojiUrl, hint)
            } else {
                com.vitorpamplona.quartz.nip25Reactions.ReactionEvent
                    .build(reaction, hint)
            }
        return com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
            .assembleRumor<com.vitorpamplona.quartz.nip25Reactions.ReactionEvent>(
                signer.pubKey,
                template,
            )
    }

    /** The group's current MLS epoch, or null when we are not a member. */
    fun currentEpoch(nostrGroupId: HexKey): Long? = groupManager.getGroup(nostrGroupId)?.epoch

    /**
     * The kind:1009 edit rumor alone, for a caller that sends it through its own
     * show-then-publish path (the app's composer) rather than [buildMessageEdit].
     */
    fun buildMessageEditRumor(
        targetEventId: HexKey,
        replacement: String,
    ): Event {
        val template =
            eventTemplate<Event>(kind = MarmotAppEvent.KIND_EDIT, description = replacement) {
                addUnique(arrayOf("e", targetEventId))
            }
        return RumorAssembler.assembleRumor(signer.pubKey, template)
    }

    /**
     * Build a kind:1009 edit that replaces the text of a prior message.
     *
     * An edit is not chat and must never render as its own row: the
     * replacement is overlaid on the original body, and a reader who was
     * caught up with the original is caught up with the edit. It carries
     * exactly one `e` tag naming its target — an edit that named several would
     * leave every client to pick one, and they would not all pick the same.
     *
     * Authorship is checked at READ time, not here: only the original author
     * may replace their own words, and a receiver enforces that against the
     * message it actually holds rather than trusting the sender to have.
     */
    suspend fun buildMessageEdit(
        nostrGroupId: HexKey,
        targetEventId: HexKey,
        replacement: String,
        persistOwn: Boolean = true,
    ): TextMessageBundle {
        val innerEvent = buildMessageEditRumor(targetEventId, replacement)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /**
     * Build a kind:5 deletion inner event targeting one or more prior inner
     * events in the same group. Unsigned rumor (MIP-03); e-tag + k-tag for
     * each target per NIP-09.
     */
    suspend fun buildDeletionMessage(
        nostrGroupId: HexKey,
        targetEvents: List<Event>,
        persistOwn: Boolean = true,
    ): TextMessageBundle {
        val innerEvent = buildDeletionRumor(targetEvents)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /**
     * The kind-4891 rumor with which an admin deletes any member's chat message
     * ([targetEventId], a kind 9 in this group), in the exact v1 shape of
     * `features/content-moderation.md`. Receivers honour it only when this
     * account is an active admin in the epoch it is sent in.
     */
    suspend fun buildAdminDeletionRumor(targetEventId: HexKey): Event =
        RumorAssembler.assembleRumor(
            signer.pubKey,
            eventTemplate<Event>(kind = MarmotAdminDeletion.KIND, description = MarmotAdminDeletion.CONTENT) {
                MarmotAdminDeletion.tags(targetEventId).forEach { add(it) }
            },
        )

    /**
     * Build (and optionally persist) a kind-4891 admin deletion of another
     * member's kind-9 message. See [buildAdminDeletionRumor].
     */
    suspend fun buildAdminDeletionMessage(
        nostrGroupId: HexKey,
        targetEventId: HexKey,
        persistOwn: Boolean = true,
    ): TextMessageBundle {
        check(isGroupAdmin(nostrGroupId)) { "Only a group admin may delete another member's message" }
        val innerEvent = buildAdminDeletionRumor(targetEventId)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /**
     * The kind-1984 rumor with which a member reports [target], another message
     * in this group, for [reason]. Every member sees it and who sent it; it hides
     * or deletes nothing by itself. [explanation] is free text, as in NIP-56.
     */
    suspend fun buildReportRumor(
        target: Event,
        reason: MarmotReport.Reason,
        explanation: String,
    ): Event =
        RumorAssembler.assembleRumor(
            signer.pubKey,
            eventTemplate<Event>(kind = MarmotReport.KIND, description = explanation) {
                MarmotReport.tags(target.id, target.pubKey, reason).forEach { add(it) }
            },
        )

    /**
     * The kind-1985 rumor with which an admin dismisses [reportIds] (kind 1984s in
     * this group), or null when there are none or more than MDK sends at once.
     * Receivers honour it only when this account is an active admin in the epoch
     * it is sent in.
     */
    suspend fun buildReportDismissalRumor(
        reportIds: Collection<HexKey>,
        explanation: String,
    ): Event? {
        val tags = MarmotReportDismissal.tags(reportIds) ?: return null
        return RumorAssembler.assembleRumor(
            signer.pubKey,
            eventTemplate<Event>(kind = MarmotReportDismissal.KIND, description = explanation) {
                tags.forEach { add(it) }
            },
        )
    }

    /** Whether this account is an active admin of [nostrGroupId] now, and so may send a kind 4891 or 1985. */
    fun isGroupAdmin(nostrGroupId: HexKey): Boolean = groupView(nostrGroupId)?.adminPubkeys?.contains(signer.pubKey) == true

    /**
     * Whether this account may delete [target], another member's message in
     * [nostrGroupId], for everyone with [buildAdminDeletionRumor]: only a chat
     * message (kind 9), and only as an admin of the current epoch, which is the
     * one receivers check the deletion against (`features/content-moderation.md`).
     * The author's own messages go through [buildDeletionRumor] instead.
     */
    fun canAdminDelete(
        nostrGroupId: HexKey,
        target: Event,
    ): Boolean = target.kind == ChatEvent.KIND && target.pubKey != signer.pubKey && isGroupAdmin(nostrGroupId)

    /** The inner kind:5 deletion rumor alone. See [buildTextRumor]. */
    suspend fun buildDeletionRumor(targetEvents: List<Event>): DeletionRequestEvent {
        require(targetEvents.isNotEmpty()) { "buildDeletionRumor: targetEvents must not be empty" }
        return RumorAssembler.assembleRumor(signer.pubKey, DeletionRequestEvent.build(targetEvents))
    }

    /**
     * A single invitee for [addMemberInvites]: whose KeyPackage is consumed, the bare
     * KeyPackage bytes as published, and the id of the event that carried them
     * (the Welcome must reference it so the invitee can retire that KeyPackage).
     */
    data class MemberInvite(
        val memberPubKey: HexKey,
        val keyPackageBytes: ByteArray,
        val keyPackageEventId: HexKey,
    )

    /**
     * Add a member to a group by consuming their published KeyPackage: a
     * kind 30443 [KeyPackageEvent] or, for a peer still on MDK's legacy path,
     * a kind 443 `LegacyKeyPackageEvent`.
     *
     * Convenience over [addMember] that handles base64 decoding and lifts the
     * event id into the WelcomeDelivery. Prefer this overload — both the UI's
     * `Account.addMarmotGroupMember` and the CLI's `group add` command call it.
     */
    suspend fun addMember(
        nostrGroupId: HexKey,
        keyPackageEvent: PublishedKeyPackage,
        relays: List<NormalizedRelayUrl>,
    ): Pair<OutboundGroupEvent?, WelcomeDelivery?> {
        val (event, welcomes) = addMembers(nostrGroupId, listOf(keyPackageEvent), relays)
        return Pair(event, welcomes.firstOrNull())
    }

    /**
     * Add a member to a group.
     * Returns the commit GroupEvent to publish, and the WelcomeDelivery for the new member.
     */
    suspend fun addMember(
        nostrGroupId: HexKey,
        memberPubKey: HexKey,
        keyPackageBytes: ByteArray,
        keyPackageEventId: HexKey,
        relays: List<NormalizedRelayUrl>,
    ): Pair<OutboundGroupEvent?, WelcomeDelivery?> {
        val (event, welcomes) =
            addMemberInvites(
                nostrGroupId,
                listOf(MemberInvite(memberPubKey, keyPackageBytes, keyPackageEventId)),
                relays,
            )
        return Pair(event, welcomes.firstOrNull())
    }

    /**
     * Add several members to a group in a SINGLE commit, from their published
     * KeyPackages (either kind). See [addMemberInvites] for the batching contract.
     */
    @OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)
    suspend fun addMembers(
        nostrGroupId: HexKey,
        keyPackageEvents: List<PublishedKeyPackage>,
        relays: List<NormalizedRelayUrl>,
    ): Pair<OutboundGroupEvent?, List<WelcomeDelivery>> =
        addMemberInvites(
            nostrGroupId = nostrGroupId,
            invites =
                keyPackageEvents.map {
                    MemberInvite(
                        memberPubKey = it.pubKey,
                        keyPackageBytes =
                            kotlin.io.encoding.Base64
                                .decode(it.keyPackageBase64()),
                        keyPackageEventId = it.id,
                    )
                },
            relays = relays,
        )

    /**
     * Add several members to a group in a SINGLE commit.
     *
     * RFC 9420 §12.4.3.1 lets one Commit carry N Add proposals and one Welcome
     * holding N `EncryptedGroupSecrets`, one per added member keyed by their
     * KeyPackage reference. So the group advances by exactly ONE epoch no
     * matter how many people join, and every invitee receives the SAME Welcome
     * bytes — each finds its own secrets entry. MDK (and therefore White
     * Noise) batches this way, so a per-invitee commit loop would diverge from
     * the reference on epoch numbers and round trips alike.
     *
     * Returns the commit GroupEvent that was published, and one WelcomeDelivery
     * per invitee — empty if the commit was not confirmed by any relay.
     *
     * The event is NULL for a founding add, which publishes no commit at all;
     * see [isFoundingAdd]. Callers must treat null as "there is nothing to
     * deliver to peers", not as failure — the Welcomes are the delivery.
     */
    suspend fun addMemberInvites(
        nostrGroupId: HexKey,
        invites: List<MemberInvite>,
        relays: List<NormalizedRelayUrl>,
    ): Pair<OutboundGroupEvent?, List<WelcomeDelivery>> {
        require(invites.isNotEmpty()) { "addMemberInvites: invites must not be empty" }
        // Several KeyPackages of one account are several devices, and each is
        // invited (`foundation/key-packages.md`, "Selection and lifecycle"). The
        // same KeyPackage twice is a mistake.
        require(invites.map { it.keyPackageEventId }.toSet().size == invites.size) {
            "addMemberInvites: the same KeyPackage appears twice in one commit"
        }
        // `device-group.md` "Creating a chat": a client implementing device groups never adds its own
        // account's PUBLISHED KeyPackages; its siblings join with private ones ([addWithSiblings]).
        require(deviceGroupConfig == null || invites.none { it.memberPubKey == signer.pubKey }) {
            "addMemberInvites: in device-group mode this account's devices are added only with private KeyPackages"
        }

        // Verify that each KeyPackage credential matches the expected member
        // pubkey. Accepts either framing — a peer's published KeyPackage is an
        // MLSMessage, and bare bytes still arrive from our own pre-fix
        // publications sitting on relays.
        val decoded =
            invites.map { invite ->
                val kp = KeyPackageUtils.decodeKeyPackage(invite.keyPackageBytes)
                val credential = kp.leafNode.credential
                require(credential is Credential.Basic) {
                    "KeyPackage must use BasicCredential"
                }
                require(credential.identity.toHexKey() == invite.memberPubKey) {
                    "KeyPackage credential identity does not match memberPubKey"
                }
                // `nostr-welcome-wrap-key-v1.md` "Validation": a malformed wrap key, or one advertised
                // and missing, rejects the candidate before the Commit, never a silent kind 444.
                (NostrWelcomeWrapKeyV1.presenceIn(kp) as? NostrWelcomeWrapKeyV1.Presence.Invalid)?.let {
                    throw IllegalArgumentException("KeyPackage rejected: ${it.reason}")
                }
                ComponentReceiverRules.keyPackageSelectionProblem(kp.extensions)?.let {
                    throw IllegalArgumentException("KeyPackage rejected: $it")
                }
                // `account-identity-proof-v3.md`, local scope: every proof a KeyPackage this device
                // invites carries must verify, a 0x8011 included; and a current-profile KeyPackage
                // carries the v2 proof 0x8009 whatever the group requires (marmot#564).
                val suite = AccountIdentityProofV2.ciphersuiteOf(kp) ?: throw IllegalArgumentException("KeyPackage rejected: unknown ciphersuite")
                val dictionary = AppDataDictionary.fromExtensions(kp.leafNode.extensions)
                val currentProfile = dictionary?.let { ComponentsList.supportedOrRequired(it) }.orEmpty().let { AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 in it || AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in it }
                if (currentProfile) {
                    AccountIdentityProofs.keyPackageProblem(kp.leafNode, suite, AccountIdentityProofs.ProofSet.NONE, AccountIdentityProofs.Scope.LOCAL)?.let {
                        throw IllegalArgumentException("KeyPackage rejected: $it")
                    }
                }
                kp
            }

        // Post-quantum key pins: a KeyPackage whose key differs from the pin, or that dropped
        // 0x8011 while pinned, is refused until the user confirms the new key.
        // One selection per account: first contact pins every key its devices show (marmot#562).
        peerPqKeyPins?.let { pins ->
            val byAccount =
                decoded.groupBy({ kp -> (kp.leafNode.credential as Credential.Basic).identity.toHexKey() }) { kp ->
                    val suite = AccountIdentityProofV2.ciphersuiteOf(kp) ?: throw IllegalArgumentException("KeyPackage rejected: unknown ciphersuite")
                    verifiedPqHash(kp.leafNode, suite)
                }
            val conflicts = byAccount.flatMap { (account, hashes) -> pins.checkKeyPackages(account, hashes) }
            if (conflicts.isNotEmpty()) throw PeerPqKeyUnconfirmedException(conflicts)
        }

        // The BARE KeyPackages, not the bytes as published. Transport framing
        // is the Marmot layer's business; MLS takes the struct.
        val keyPackageBytes = decoded.map { it.toTlsBytes() }

        if (isFoundingAdd(nostrGroupId)) {
            return commitFoundingAdd(nostrGroupId, invites, relays, keyPackageBytes, decoded)
        }

        // `account-devices-v1.md`, "Sender rules": a device adds a KeyPackage of
        // its own account to a group that already has members only once it has
        // authenticated that KeyPackage as a device its user approved. Anyone
        // holding the account key can publish one, and this client has no such
        // authentication, so it never commits a same-account Add after founding.
        require(invites.none { it.memberPubKey == signer.pubKey }) {
            "addMemberInvites: this client does not add devices of its own account to an existing group"
        }

        // `features/ratchet-tree-reference.md`: one tree source per Commit. A reference only when every
        // added KeyPackage can follow one; if no endpoint stores the blob, the Commit was abandoned
        // before its publish obligation started and the invitees are added inline instead.
        if (wantsTreeByReference(nostrGroupId, decoded, keyPackageBytes)) {
            addMembersByTreeReference(nostrGroupId, invites, relays, keyPackageBytes)?.let { return it }
        }

        // Per RFC 9420 §12.4 (and MDK), the outbound kind:445 MUST be
        // outer-encrypted with the pre-commit (epoch-N) exporter secret so
        // that other existing members still at epoch N can decrypt and
        // process the commit. CommitResult.preCommitExporterSecret carries
        // that key.
        val publication =
            commitAndPublish(nostrGroupId, relays) {
                groupManager.stageAddMembers(nostrGroupId, keyPackageBytes)
            }

        // The Welcomes are SEPARATE, retryable per-invitee delivery obligations
        // that only exist once the Add is canonical. A Welcome for an epoch
        // no relay accepted would invite someone into a group that does not
        // exist anywhere else.
        val welcomeDeliveries =
            if (publication.confirmed) {
                invites.mapNotNull { invite ->
                    welcomeSender.wrapWelcome(
                        commitResult = publication.commitResult,
                        recipientPubKey = invite.memberPubKey,
                        keyPackageEventId = invite.keyPackageEventId,
                        relays = relays,
                        nostrGroupId = nostrGroupId,
                        keyPackage = KeyPackageUtils.decodeKeyPackage(invite.keyPackageBytes),
                    )
                }
            } else {
                emptyList()
            }

        return Pair(publication.event, welcomeDeliveries)
    }

    /** The blob a tree-by-reference Commit uploaded, before any delivery names it. */
    private class UploadedTree(
        val locators: List<RatchetTreeLocator>,
        val blobSha256: HexKey,
        val blobSize: Long,
    ) {
        /** The reference a delivery released now carries: available for 30 days from release. */
        fun releasedNow(): RatchetTreeReference = RatchetTreeReference(locators, blobSha256, blobSize, (TimeUtils.now() + RatchetTreeSendPolicy.AVAILABILITY_SECS).toULong())
    }

    private class RatchetTreeUploadFailedException : Exception("no blob endpoint stored the ratchet tree")

    private class GroupMovedDuringUploadException : Exception("the group moved while its tree was uploaded")

    /** Deletes [tree]'s blob from every endpoint now: no Commit will name it. */
    private suspend fun abandonTree(tree: UploadedTree?) {
        val uploaded = tree ?: return
        val blobs = ratchetTreeBlobs ?: return
        try {
            ratchetTreeBlobLedger?.abandon(uploaded.blobSha256, blobs)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            // Kept in the ledger: its deadline deletes it.
            Log.w("MarmotManager", "could not delete an abandoned tree blob", e)
        }
    }

    /**
     * Whether an Add of [keyPackages] into [nostrGroupId] sends its tree by reference: [ratchetTreeBlobs]
     * is set, every KeyPackage lists `0xf2e1`, and [ratchetTreeSendPolicy] asks for it.
     */
    private fun wantsTreeByReference(
        nostrGroupId: HexKey,
        keyPackages: List<MlsKeyPackage>,
        keyPackageBytes: List<ByteArray>,
    ): Boolean {
        if (ratchetTreeBlobs == null || keyPackages.isEmpty()) return false
        if (!keyPackages.all { MarmotCapabilities.joinsFromTreeReference(it) }) return false
        return when (ratchetTreeSendPolicy) {
            RatchetTreeSendPolicy.INLINE -> {
                false
            }

            RatchetTreeSendPolicy.WHEN_SUPPORTED -> {
                true
            }

            RatchetTreeSendPolicy.WHEN_LARGE -> {
                // The tree grows by roughly each added leaf; a Welcome travels base64 inside two NIP-44
                // layers, each again base64: about 7/3 of the MLS bytes on the wire.
                val group = groupManager.getGroup(nostrGroupId) ?: return false
                val treeBytes = inlineTreeBytes(group)?.size ?: return false
                (treeBytes.toLong() + keyPackageBytes.sumOf { it.size.toLong() }) * 7 / 3 > RatchetTreeSendPolicy.INLINE_THRESHOLD_BYTES
            }
        }
    }

    /** The `ratchet_tree` extension data [group]'s GroupInfo carries: what an inline Welcome would. */
    private fun inlineTreeBytes(group: MlsGroup): ByteArray? =
        group
            .groupInfo()
            .extensions
            .firstOrNull { it.extensionType == WelcomeInspection.RATCHET_TREE_EXTENSION_TYPE }
            ?.extensionData

    /**
     * Encrypt the tree of [staged]'s resulting epoch and store it (`features/ratchet-tree-reference.md`,
     * "Blob" and "Upload"): the group's default media endpoints first, then the app's servers.
     * Null when no endpoint stored it.
     */
    private suspend fun uploadTree(
        nostrGroupId: HexKey,
        staged: MlsGroupManager.StagedCommit,
    ): UploadedTree? {
        val blobs = ratchetTreeBlobs ?: return null
        val resulting = MlsGroup.restore(staged.pendingState, MarmotGroupPolicy)
        val tree = inlineTreeBytes(resulting) ?: return null
        val treeKey = RatchetTreeBlob.treeKey(resulting)
        val blob =
            try {
                RatchetTreeBlob.seal(tree, treeKey)
            } finally {
                treeKey.fill(0)
            }
        val hash = RatchetTreeBlob.hashOf(blob)
        val preferred = encryptedMediaPolicy(nostrGroupId)?.defaultBlobEndpoints?.map { it.baseUrl }.orEmpty()
        // A fresh key for this blob alone: it authorizes the upload, any re-upload and the deletion.
        val authKey = KeyPair().privKey ?: return null
        val roots =
            blobs
                .upload(blob, preferred, authKey)
                .map { RatchetTreeLocator.normalizeRoot(it) }
                .distinct()
                .take(RatchetTreeReference.MAX_LOCATORS)
        if (roots.isEmpty()) return null
        ratchetTreeBlobLedger?.add(RatchetTreeBlobRecord.of(blob, hash, roots, authKey, TimeUtils.now()))
        return UploadedTree(roots.map { RatchetTreeLocator.blossom(it, hash) }, hash, blob.size.toLong())
    }

    /**
     * One delivery per invitee, each Welcome holding only that invitee's `EncryptedGroupSecrets` (a
     * reference delivery MUST) and naming the uploaded tree in a `ratchet_tree` tag.
     */
    private suspend fun treeReferenceWelcomes(
        welcomeBytes: ByteArray,
        invites: List<MemberInvite>,
        uploaded: UploadedTree,
        relays: List<NormalizedRelayUrl>,
        nostrGroupId: HexKey,
    ): List<WelcomeDelivery> {
        val byRef = WelcomeInspection.splitPerRecipient(welcomeBytes).associate { (ref, bytes) -> ref.toHexKey() to bytes }
        val reference = uploaded.releasedNow()
        ratchetTreeBlobLedger?.released(uploaded.blobSha256, reference.availableUntil.toLong())
        return invites.mapNotNull { invite ->
            val keyPackage = KeyPackageUtils.decodeKeyPackage(invite.keyPackageBytes)
            val single = byRef[keyPackage.reference().toHexKey()] ?: return@mapNotNull null
            welcomeSender.wrapWelcomeBytes(
                welcomeBytes = single,
                recipientPubKey = invite.memberPubKey,
                keyPackageEventId = invite.keyPackageEventId,
                relays = relays,
                nostrGroupId = nostrGroupId,
                ratchetTree = reference,
                keyPackage = keyPackage,
            )
        }
    }

    /**
     * [addMemberInvites] with the tree by reference, for a group past its founding. Null when no endpoint
     * stored the blob: nothing was published, and the caller adds the invitees inline.
     */
    private suspend fun addMembersByTreeReference(
        nostrGroupId: HexKey,
        invites: List<MemberInvite>,
        relays: List<NormalizedRelayUrl>,
        keyPackageBytes: List<ByteArray>,
    ): Pair<OutboundGroupEvent?, List<WelcomeDelivery>>? {
        var uploaded: UploadedTree? = null
        var published: CommitPublication? = null
        for (attempt in 1..TREE_REFERENCE_ATTEMPTS) {
            uploaded = null
            try {
                published =
                    commitAndPublish(nostrGroupId, relays) {
                        val staged = groupManager.stageAddMembersTreeByReference(nostrGroupId, keyPackageBytes)
                        // The blob is stored before the Commit's publish obligation starts, so a Welcome
                        // naming it never goes out unless it was stored.
                        val tree = uploadTree(nostrGroupId, staged) ?: throw RatchetTreeUploadFailedException()
                        uploaded = tree
                        // The upload ran on the network while a peer's Commit could land: a Commit staged
                        // on the epoch the group left would only compete with it. Nothing is durable yet,
                        // so it is dropped, with its blob, and staged again on the group as it is now.
                        if (!isCurrentState(nostrGroupId, staged.priorState)) throw GroupMovedDuringUploadException()
                        staged
                    }
                break
            } catch (e: RatchetTreeUploadFailedException) {
                Log.w("MarmotManager") { "addMembers($nostrGroupId): ${e.message}; adding the invitees with an inline tree" }
                return null
            } catch (e: GroupMovedDuringUploadException) {
                abandonTree(uploaded)
                Log.d("MarmotManager") { "addMembers($nostrGroupId): the group moved during the tree upload (attempt $attempt)" }
                if (attempt == TREE_REFERENCE_ATTEMPTS) return null
            } catch (e: Exception) {
                // No Commit names the blob: "an inviter that abandons a Commit deletes its blob". A
                // cancelled one is left to the ledger, whose deadline deletes it.
                if (e !is CancellationException) abandonTree(uploaded)
                throw e
            }
        }
        val tree = uploaded ?: return null
        val publication = published ?: return null
        val welcomeBytes = publication.commitResult.welcomeBytes
        val deliveries =
            if (publication.confirmed && welcomeBytes != null) {
                treeReferenceWelcomes(welcomeBytes, invites, tree, relays, nostrGroupId)
            } else {
                emptyList()
            }
        return Pair(publication.event, deliveries)
    }

    /**
     * Is the next Add the group's FOUNDING Add — the one immediately after
     * one-member epoch-0 creation?
     *
     * True only while the group is at epoch 0 and the creator is its sole
     * member. Both conditions matter: epoch 0 alone is not enough, because a
     * group that has already merged its founding Add is at epoch 1, and a
     * sole-member group at a later epoch (everyone else removed) is an
     * ordinary group whose commits peers may still be waiting for.
     */
    private fun isFoundingAdd(nostrGroupId: HexKey): Boolean {
        val group = groupManager.getGroup(nostrGroupId) ?: return false
        return group.epoch == 0L && group.currentMemberIdentities().size == 1
    }

    /**
     * Merge the founding Add Commit locally and send only the Welcomes.
     *
     * `protocol-core/publish-lifecycle.md`: "When founding creation includes
     * initial invitees, the creator next prepares and locally merges one
     * founding Add Commit from epoch 0 to epoch 1. That Commit also has an
     * empty group-message publication obligation: the creator is the only
     * pre-existing member, so no peer can be forked by failure to publish it."
     *
     * So this is NOT publish-before-apply. There is no peer at epoch 0 to fork,
     * and every invitee learns the epoch-1 state from the Welcome's GroupInfo
     * and ratchet tree rather than from the commit. Publishing it anyway did
     * three bad things: it made group creation with invitees depend on a relay
     * acknowledgement that the spec does not require, so a creation against an
     * unreachable relay silently produced an empty epoch-0 group; it spent a
     * signature and an outer encryption on bytes with no audience; and it left
     * a kind:445 on relays that a joiner can receive BEFORE its Welcome, which
     * the reference implementation calls a "welcome-before-commit AlreadyAtEpoch
     * bounce" and avoids for the same reason.
     *
     * The exception stops here. This is the last commit that skips the publish
     * obligation; every later one takes [commitAndPublish].
     */
    private suspend fun commitFoundingAdd(
        nostrGroupId: HexKey,
        invites: List<MemberInvite>,
        relays: List<NormalizedRelayUrl>,
        keyPackageBytes: List<ByteArray>,
        keyPackages: List<MlsKeyPackage>,
    ): Pair<OutboundGroupEvent?, List<WelcomeDelivery>> {
        requireOutboundAllowed(nostrGroupId, "add the founding members")
        val requireAccountDevices = foundingRequiresAccountDevices(nostrGroupId, keyPackages)
        val requirePq = foundingRequiresPqIdentity(nostrGroupId, keyPackages)
        Log.d("MarmotManager") {
            "commitFoundingAdd($nostrGroupId): ${invites.size} founding invitee(s), merging locally" +
                (if (requireAccountDevices) ", requiring account-devices" else "") +
                if (requirePq) ", requiring 0x8011" else ""
        }

        // A founding creation uploads its tree before its canonical write, and uses the inline source
        // when no endpoint stores it (`features/ratchet-tree-reference.md`, "Upload").
        var uploaded: UploadedTree? = null
        var byReference: MlsGroupManager.StagedCommit? = null
        if (wantsTreeByReference(nostrGroupId, keyPackages, keyPackageBytes)) {
            val candidate = groupManager.stageFoundingAdd(nostrGroupId, keyPackageBytes, requireAccountDevices, treeByReference = true, requirePqIdentity = requirePq)
            uploaded = uploadTree(nostrGroupId, candidate)
            if (uploaded != null) byReference = candidate
        }
        val staged = byReference ?: groupManager.stageFoundingAdd(nostrGroupId, keyPackageBytes, requireAccountDevices, requirePqIdentity = requirePq)

        // Straight to canonical. No obligation is prepared, so there is no
        // record that could later be retried or resolved — which is the point:
        // an obligation with no recipients is one the gate would have to
        // invent an outcome for.
        groupManager.installState(nostrGroupId, staged.pendingState)
        publishGate.satisfyEmptyObligation(nostrGroupId)

        // The same derived rows a confirmed commit gets. Deliberately WITHOUT
        // recordLocalCommit and markMessageProcessed: both exist to reconcile
        // a commit that went to relays, and this one never did.
        recordRetentionForCurrentEpoch(nostrGroupId)
        syncGroupSystemRows(nostrGroupId, actor = signer.pubKey)

        // Each Welcome is its own retryable per-invitee delivery obligation,
        // and unlike the published path they are sent unconditionally: the Add
        // is already canonical, so there is no "commit nobody accepted" case in
        // which a Welcome would invite someone into a group that exists nowhere.
        val foundingTree = uploaded
        val foundingWelcome = staged.result.welcomeBytes
        val welcomeDeliveries =
            if (foundingTree != null && foundingWelcome != null) {
                treeReferenceWelcomes(foundingWelcome, invites, foundingTree, relays, nostrGroupId)
            } else {
                invites.mapNotNull { invite ->
                    welcomeSender.wrapWelcome(
                        commitResult = staged.result,
                        recipientPubKey = invite.memberPubKey,
                        keyPackageEventId = invite.keyPackageEventId,
                        relays = relays,
                        nostrGroupId = nostrGroupId,
                        keyPackage = KeyPackageUtils.decodeKeyPackage(invite.keyPackageBytes),
                    )
                }
            }

        lastFoundingWelcome = staged.result.welcomeBytes
        // The founding admission's generation is the post-founding (epoch 1) context.
        deviceGroups?.onChatAdmitted(nostrGroupId, founded = true)
        return Pair(null, welcomeDeliveries)
    }

    /** The Welcome bytes of the last founding Add, for the sibling Welcomes [addWithSiblings] sends. */
    private var lastFoundingWelcome: ByteArray? = null

    /** What [addWithSiblings] did. */
    class SiblingAddResult(
        /** The commit to publish; null for a founding Add, which publishes none. */
        val event: OutboundGroupEvent?,
        /** The Welcomes of other accounts' invitees, as [addMemberInvites] returns them. */
        val welcomes: List<WelcomeDelivery>,
        /**
         * The Welcome for the siblings added with private KeyPackages: sent only inside the device
         * group, never as a kind 444 (`device-group.md` "Sending a sibling Welcome"). Null when the
         * commit was not confirmed.
         */
        val siblingWelcome: ByteArray?,
    )

    /**
     * [addMemberInvites] that also adds this account's own linked devices with the private
     * KeyPackages they handed this device ([siblingKeyPackages], already admitted by the device
     * group's rules). In the founding Add they join beside [invites]; later, with no [invites], the
     * Commit is a same-account Add, which a group requiring `0x800d` accepts from any member.
     */
    suspend fun addWithSiblings(
        nostrGroupId: HexKey,
        invites: List<MemberInvite>,
        siblingKeyPackages: List<ByteArray>,
        relays: List<NormalizedRelayUrl>,
    ): SiblingAddResult {
        require(invites.isNotEmpty() || siblingKeyPackages.isNotEmpty()) { "addWithSiblings: nothing to add" }
        val siblings = siblingKeyPackages.map { KeyPackageUtils.decodeKeyPackage(it) }
        for (kp in siblings) {
            val credential = kp.leafNode.credential
            require(credential is Credential.Basic && credential.identity.toHexKey() == signer.pubKey) { "a sibling KeyPackage is this account's" }
        }
        if (siblings.isEmpty()) {
            val (event, welcomes) = addMemberInvites(nostrGroupId, invites, relays)
            return SiblingAddResult(event, welcomes, null)
        }
        if (isFoundingAdd(nostrGroupId)) {
            val decoded = invites.map { KeyPackageUtils.decodeKeyPackage(it.keyPackageBytes) }
            lastFoundingWelcome = null
            val (_, welcomes) = commitFoundingAdd(nostrGroupId, invites, relays, (decoded + siblings).map { it.toTlsBytes() }, decoded + siblings)
            return SiblingAddResult(null, welcomes, lastFoundingWelcome)
        }
        require(invites.isEmpty()) { "addWithSiblings: add other accounts and siblings in separate commits" }
        val publication =
            commitAndPublish(nostrGroupId, relays) {
                groupManager.stageOwn(nostrGroupId) { clone ->
                    siblings.forEach { clone.proposeAdd(it.toTlsBytes()) }
                    clone.commit()
                }
            }
        return SiblingAddResult(publication.event, emptyList(), if (publication.confirmed) publication.commitResult.welcomeBytes else null)
    }

    // --- Device-group plumbing: the device group is an ordinary MLS group to the publish gate,
    // convergence and subscriptions, so its commits fork and settle like any group's (MDK runs it
    // through the same CGKA engine: `marmot-app/src/client/device_group.rs` host_may_see_group,
    // `cgka-engine/src/commit_class.rs` priority). Only its traffic is routed elsewhere.

    /** Registers a device group this device just created at epoch 0. */
    internal suspend fun adoptCreatedDeviceGroup(
        nostrGroupId: HexKey,
        group: MlsGroup,
    ) {
        groupManager.adoptGroup(nostrGroupId, group)
        publishGate.satisfyEmptyObligation(nostrGroupId)
        inboundProcessor.trackGroup(nostrGroupId)
        desync.seed(nostrGroupId, TimeUtils.now())
        subscriptionManager.subscribeGroup(nostrGroupId)
    }

    /** Registers a device group this device joined through its link's Welcome. */
    internal suspend fun adoptJoinedDeviceGroup(
        nostrGroupId: HexKey,
        group: MlsGroup,
    ) {
        groupManager.adoptGroup(nostrGroupId, group)
        inboundProcessor.trackGroup(nostrGroupId)
        desync.seed(nostrGroupId, TimeUtils.now())
        publishGate.clearGate(nostrGroupId)
        subscriptionManager.subscribeGroup(nostrGroupId)
    }

    /** The founding Add of a device group: merged locally with an empty publish obligation. */
    internal suspend fun installDeviceGroupFounding(
        nostrGroupId: HexKey,
        staged: MlsGroupManager.StagedCommit,
    ) {
        groupManager.installState(nostrGroupId, staged.pendingState)
        publishGate.satisfyEmptyObligation(nostrGroupId)
    }

    /** Publishes a staged device-group Commit under publish-before-apply; null when no relay confirmed it. */
    internal suspend fun publishDeviceGroupCommit(
        nostrGroupId: HexKey,
        staged: MlsGroupManager.StagedCommit,
    ): OutboundGroupEvent? {
        val publication = commitAndPublish(nostrGroupId, groupRelays(nostrGroupId)) { staged }
        return if (publication.confirmed) publication.event else null
    }

    /**
     * The Welcome for a device group's Add, to this account itself (`device-group.md` "Approving"):
     * kind 444, or kind 442 when the linked device's [keyPackage] carries a `0x8014` wrap key.
     */
    internal suspend fun wrapDeviceGroupWelcome(
        nostrGroupId: HexKey,
        welcomeBytes: ByteArray,
        keyPackageEventId: HexKey,
        keyPackage: MlsKeyPackage? = null,
    ): WelcomeDelivery = welcomeSender.wrapWelcomeBytes(welcomeBytes, signer.pubKey, keyPackageEventId, groupRelays(nostrGroupId), nostrGroupId, keyPackage = keyPackage)

    /** Drops a device group this device was removed from, or reset. */
    internal suspend fun discardDeviceGroup(nostrGroupId: HexKey) {
        inboundProcessor.forgetGroup(nostrGroupId) {
            subscriptionManager.unsubscribeGroup(nostrGroupId)
            publishGate.forget(nostrGroupId)
            groupManager.removeGroupState(nostrGroupId)
            desync.forget(nostrGroupId)
        }
    }

    /**
     * Joins a chat through a sibling Welcome the device group admitted, with the private KeyPackage
     * [bundle] this device issued (`device-group.md` "Receiving a sibling Welcome"). Joining consumes
     * the KeyPackage; the caller deletes it.
     */
    suspend fun joinSiblingWelcome(
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
    ): WelcomeResult {
        val result = inboundProcessor.joinWithBundle(welcomeBytes, bundle)
        if (result is WelcomeResult.Joined) {
            desync.seed(result.nostrGroupId, TimeUtils.now())
            publishGate.clearGate(result.nostrGroupId)
            subscriptionManager.subscribeGroup(result.nostrGroupId)
            recordRetentionForCurrentEpoch(result.nostrGroupId)
            syncGroupSystemRows(result.nostrGroupId)
        }
        return result
    }

    /**
     * `account-identity-proof-v3.md`, "New group selection": the founded group requires `{0x8011}`
     * when the creator's leaf and every founding invitee carry a valid `0x8011`, unless
     * [newGroupPqSelection] keeps new groups of a classical suite on `{0x8009}`. A post-quantum
     * suite always takes `{0x8011}` then: push v1 is impossible there, as in MDK.
     */
    private fun foundingRequiresPqIdentity(
        nostrGroupId: HexKey,
        keyPackages: List<MlsKeyPackage>,
    ): Boolean {
        if (pqIdentity == null) return false
        val group = groupManager.getGroup(nostrGroupId) ?: return false
        if (!MarmotProtocolProfile.isCurrent(group.extensions)) return false
        if (AccountIdentityProofs.requiredBy(group.extensions).v3) return false
        val groupSuite = suiteOf(group)
        if (!groupSuite.isPostQuantum && newGroupPqSelection != NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY) return false
        if (group.members().any { !AccountIdentityProofs.carriesValidV3(it.second, groupSuite) }) return false
        return keyPackages.all { kp ->
            val suite = AccountIdentityProofV2.ciphersuiteOf(kp) ?: return@all false
            AccountIdentityProofs.carriesValidV3(kp.leafNode, suite)
        }
    }

    /**
     * `protocol-core/group-setup.md`: a creator that supports

     * `marmot.group.account-devices.v1` MUST require it when its own leaf and
     * every founding KeyPackage advertise it; never in a legacy group. When
     * that founding Add would then break the component's own rules (an account
     * over the leaf limit, a `0x800d` data entry), the founding commit is
     * refused before any Welcome exists, as MDK refuses the creation, rather
     * than quietly founding a group that does not require it.
     */
    private fun foundingRequiresAccountDevices(
        nostrGroupId: HexKey,
        keyPackages: List<MlsKeyPackage>,
    ): Boolean {
        if (AccountDevicesV1.COMPONENT_ID !in supportedComponents) return false
        val group = groupManager.getGroup(nostrGroupId) ?: return false
        if (!MarmotProtocolProfile.isCurrent(group.extensions)) return false
        val leaves = group.members().map { it.second } + keyPackages.map { it.leafNode }
        return leaves.all { AccountDevicesV1.isAdvertisedBy(it) }
    }

    /**
     * Create a new MLS group.
     *
     * When [initialMetadata] is non-null it is baked into epoch 0's
     * GroupContext.extensions. Later joiners' welcomes therefore carry the
     * group name / admin list / relays from the get-go and no separate
     * "bootstrap commit" needs to be published. The bootstrap-commit path
     * works in theory, but it produces a kind:445 encrypted with epoch 0's
     * exporter secret that no post-membership peer (amethyst or wn) has,
     * so each such peer wastes their commit-retry budget on an
     * undecryptable event before processing the real state.
     */
    suspend fun createGroup(
        nostrGroupId: HexKey,
        initialMetadata: MarmotGroupData? = null,
    ): HexKey {
        Log.d("MarmotManager") { "createGroup($nostrGroupId): by ${signer.pubKey.take(8)}…" }
        val identity = signer.pubKey.hexToByteArray()
        val extras = initialMetadata?.let { listOf(it.toExtension()) } ?: emptyList()
        groupManager.createGroup(nostrGroupId, identity, initialExtensions = extras)
        // The group-creation exception: a one-member epoch-0 group has no peer
        // that failure to publish could fork, so its obligation is empty and
        // immediately satisfied. Every LATER commit takes the normal
        // publish-before-apply path.
        publishGate.satisfyEmptyObligation(nostrGroupId)
        recordRetentionForCurrentEpoch(nostrGroupId)
        inboundProcessor.trackGroup(nostrGroupId)
        desync.seed(nostrGroupId, TimeUtils.now())
        subscriptionManager.subscribeGroup(nostrGroupId)
        markCreatedLocally(nostrGroupId)
        Log.d("MarmotManager") { "createGroup($nostrGroupId): persisted and subscribed" }
        return nostrGroupId
    }

    /**
     * Create a CURRENT-PROFILE group (`app-components/`, the `0x8009` profile).
     *
     * The difference from [createGroup] is what the group requires of its
     * members: a current-profile group's GroupContext requires the account
     * identity proof component, and every member leaf carries one. That is the
     * interop line — a peer running the current profile refuses a leaf without
     * it, and a legacy group cannot be upgraded into one by adding an
     * extension, because the existing leaves have no proofs to add.
     *
     * The group is built outside the manager because a leaf's identity proof
     * covers its OWN signature key, so the keypair must exist and be authorized
     * by the account signer before the leaf is built.
     *
     * Every admin must hold a leaf (the admin–leaf coupling rule every member
     * checks on each commit), so [additionalAdmins] must be among the founding
     * invitees; otherwise the founding Add is refused.
     */
    suspend fun createCurrentProfileGroup(
        nostrGroupId: HexKey,
        relays: List<String>,
        profile: GroupProfileV1? = null,
        additionalAdmins: List<ByteArray> = emptyList(),
        retention: MessageRetentionV1? = null,
        /**
         * The group's ciphersuite, fixed for its lifetime: one of [supportedCiphersuites], and one every
         * founding invitee has a KeyPackage of ([foundingCiphersuite] picks it).
         */
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): HexKey {
        require(ciphersuite.id in supportedCiphersuites) { "ciphersuite ${ciphersuite.code} is not turned on" }
        Log.d("MarmotManager") { "createCurrentProfileGroup($nostrGroupId): by ${signer.pubKey.take(8)}…" }
        val group =
            CurrentProfileGroupFactory.createGroup(
                signer = signer,
                nostrGroupId = nostrGroupId.hexToByteArray(),
                relays = relays,
                profile = profile,
                additionalAdmins = additionalAdmins,
                retention = retention,
                encryptedMedia = null,
                ciphersuite = ciphersuite,
                supportedComponents = supportedComponents,
                supportedCiphersuites = supportedCiphersuites,
                pqIdentity = pqKeyPairOrNull(),
                leafComponents = { key -> deviceGroups?.ownTagComponents(key).orEmpty() },
            )
        groupManager.adoptGroup(nostrGroupId, group)
        // Same empty-obligation exception as [createGroup]: a one-member
        // epoch-0 group has no peer that failure to publish could fork.
        publishGate.satisfyEmptyObligation(nostrGroupId)
        recordRetentionForCurrentEpoch(nostrGroupId)
        inboundProcessor.trackGroup(nostrGroupId)
        desync.seed(nostrGroupId, TimeUtils.now())
        subscriptionManager.subscribeGroup(nostrGroupId)
        markCreatedLocally(nostrGroupId)
        // A solo creation's generation is its epoch 0; a founding Add replaces it with epoch 1's.
        deviceGroups?.onChatAdmitted(nostrGroupId, founded = true)
        return nostrGroupId
    }

    /** The signature before [createCurrentProfileGroup] took a ciphersuite, kept so code compiled against it still links. */
    @Deprecated("Use the overload with ciphersuite. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    suspend fun createCurrentProfileGroup(
        nostrGroupId: HexKey,
        relays: List<String>,
        profile: GroupProfileV1?,
        additionalAdmins: List<ByteArray>,
        retention: MessageRetentionV1?,
    ): HexKey = createCurrentProfileGroup(nostrGroupId, relays, profile, additionalAdmins, retention, MlsCiphersuite.DEFAULT)

    /**
     * The ciphersuite to found a group with the accounts of [candidatesByAccount] on
     * (`foundation/key-packages.md`, "Selection and lifecycle", step 3): this client's most preferred
     * suite of [supportedCiphersuites] that every account's chosen logical devices have a fresh
     * candidate of, else `0x0001`. [compatible] is the same check an invite applies.
     */
    fun foundingCiphersuite(
        candidatesByAccount: Map<HexKey, List<KeyPackageEvent>>,
        nowSeconds: Long = TimeUtils.now(),
        compatible: (MlsKeyPackage) -> Boolean = { true },
    ): MlsCiphersuite =
        KeyPackageUtils
            .foundingCiphersuite(candidatesByAccount, MlsCiphersuite.preferenceOrder(supportedCiphersuites), nowSeconds, compatible)
            .let { MlsCiphersuite.fromId(it) ?: MlsCiphersuite.DEFAULT }

    /** A locally prepared commit, published and resolved. */
    class CommitPublication(
        val event: OutboundGroupEvent,
        val commitResult: CommitResult,
        /** Stable id of the publish obligation; a safe retry republishes its bytes. */
        val obligationId: HexKey,
        /** True when at least one relay in scope acknowledged an accept. */
        val confirmed: Boolean,
    )

    private val commitPreparationLocks = mutableMapOf<HexKey, Mutex>()
    private val commitPreparationLocksLock = Mutex()

    private suspend fun commitPreparationLock(nostrGroupId: HexKey): Mutex = commitPreparationLocksLock.withLock { commitPreparationLocks.getOrPut(nostrGroupId) { Mutex() } }

    /**
     * Prepare a local commit, publish it, and apply it only if publication was
     * acknowledged (`protocol-core/publish-lifecycle.md`).
     *
     * The commit is staged on a clone, so until an acknowledgement arrives the
     * live group has not moved. Apply-then-undo would look equivalent and is
     * not: between the two there is a window in which this client's canonical
     * state is an epoch no peer has, and a crash inside it makes the fork
     * permanent.
     */
    private suspend fun commitAndPublish(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl>,
        /**
         * The one gate this commit is allowed to pass. Only the disband path
         * uses it, and only for its own `Disbanding` gate — the gate exists to
         * carry that request, so it must not block it.
         */
        ignoringGate: LocalOutboundGate? = null,
        stage: suspend () -> MlsGroupManager.StagedCommit,
    ): CommitPublication {
        // One lock per group from the gate check to the durable obligation. The auto-commit of a
        // member's leave runs from ingest while the user may be committing a rename or an add;
        // the gate check alone let both pass before either recorded its obligation, and two
        // commits staged from one epoch fork the group.
        val (staged, event, obligation) =
            commitPreparationLock(nostrGroupId).withLock {
                requireOutboundAllowed(nostrGroupId, "commit a group-state change", ignoringGate)
                // A commit whose publish went unconfirmed leaves the group in
                // `PendingPublish`, which correctly refuses new commits — but the only
                // thing that ever resolved it was `restoreAll`, so one dropped socket
                // wedged the group until the app was restarted. Retrying this group's
                // obligations here makes the next attempt the recovery: republishing
                // the same event is safe (a peer deduplicates it by id) and a retry
                // that still fails leaves the group held exactly as before.
                if (publishGate.lifecycle(nostrGroupId) == GroupLifecycleState.PENDING_PUBLISH) {
                    retryPendingPublishObligations(onlyGroupId = nostrGroupId)
                }
                check(publishGate.canPrepareLocalCommit(nostrGroupId, ignoringGate)) {
                    "Group $nostrGroupId cannot prepare a local commit " +
                        "(lifecycle=${publishGate.lifecycle(nostrGroupId)}, gate=${publishGate.outboundGate(nostrGroupId)})"
                }

                // This commit closes the current epoch: keep its admins, against which a
                // late kind-4891 or 1985 sent in it is authorized. Inbound commits capture
                // on arrival; without this, a member whose first act after joining is a
                // commit of its own would never know who administered the epoch it joined.
                captureEpochAdmins(nostrGroupId)
                val staged = stage()
                val event =
                    outboundProcessor.buildCommitEvent(
                        nostrGroupId = nostrGroupId,
                        commitBytes = staged.result.framedCommitBytes,
                        exporterKey = staged.result.preCommitExporterSecret,
                    )

                // Durable BEFORE the publish. Publishing first would leave a crash
                // window in which peers have accepted a commit this client has no
                // memory of preparing — and on restart it would generate a
                // replacement, forking itself at the same epoch.
                val obligation =
                    publishGate.prepare(
                        groupId = nostrGroupId,
                        staged = staged,
                        outboundBytes = event.signedEvent.toJson().encodeToByteArray(),
                        recipientScope = relays.map { it.url },
                    )
                Triple(staged, event, obligation)
            }

        val confirmed =
            try {
                publisher.publish(event.signedEvent, relays.toSet())
            } catch (e: Exception) {
                Log.w("MarmotManager", "publish failed for $nostrGroupId: ${e.message}", e)
                false
            }

        if (!confirmed) {
            // Not confirmed is NOT the same as rejected: a timeout or a
            // dropped connection leaves us unable to say whether a peer took
            // the commit, so the obligation stays retryable.
            publishGate.resolve(obligation.obligationId, PublishOutcome.UNKNOWN)
            Log.w("MarmotManager") {
                "commitAndPublish($nostrGroupId): no relay acknowledged the commit — pending state " +
                    "discarded, group stays at epoch ${staged.priorState.groupContext.epoch}"
            }
            return CommitPublication(event, staged.result, obligation.obligationId, confirmed = false)
        }

        val offered =
            inboundProcessor.withGroupIngestLock(nostrGroupId) {
                publishGate.resolve(obligation.obligationId, PublishOutcome.CONFIRMED)

                // Confirmed, but the group moved on while it was in flight (a peer's
                // Commits applied from live ingest): ours did not become canonical and
                // is a competitor of theirs. Offered to convergence as any peer's
                // would be, it is selected or not on the same rule, instead of
                // rewinding the group off the branch the others are on.
                if (!isCurrentState(nostrGroupId, staged.pendingState)) {
                    Log.d("MarmotManager") { "commitAndPublish($nostrGroupId): the group moved on during the publish; our commit goes to convergence" }
                    inboundProcessor.offerOwnCommitLocked(
                        groupId = nostrGroupId,
                        framedCommitBytes = staged.result.framedCommitBytes,
                        sourceEpoch = staged.priorState.groupContext.epoch,
                        resultingState = staged.pendingState,
                    )
                } else {
                    // The published kind:445 echoes back from the relay — without this
                    // dedup our own inbound pipeline would try to re-apply a commit
                    // whose epoch we have already merged.
                    inboundProcessor.markMessageProcessed(event.marmotMessageId, nostrGroupId)
                    // Our own commit is half of any fork we are party to. Without it in
                    // the retained window a peer's competing commit has no parent to
                    // replay against, so it would be deferred as an orphan rather than
                    // compared — and the group would quietly stay split.
                    inboundProcessor.recordLocalCommitLocked(
                        groupId = nostrGroupId,
                        framedCommitBytes = staged.result.framedCommitBytes,
                        sourceEpoch = staged.priorState.groupContext.epoch,
                        preState = staged.priorState,
                    )
                    null
                }
            }

        if (offered != null) {
            if (offered is GroupEventResult.CommitPending) startConvergenceSettler()
            return CommitPublication(event, staged.result, obligation.obligationId, confirmed = true)
        }

        // Our own change is canonical state now, so it gets the same
        // derived rows a peer's commit would. The actor is known here in a
        // way it is not for an inbound commit. A member whose own SelfRemove
        // this commit swept left: we committed it, we did not remove them.
        recordRetentionForCurrentEpoch(nostrGroupId)
        syncGroupSystemRows(nostrGroupId, actor = signer.pubKey, leavers = selfRemoveSenders(staged.priorState))

        return CommitPublication(event, staged.result, obligation.obligationId, confirmed = true)
    }

    private fun isCurrentState(
        nostrGroupId: HexKey,
        state: MlsGroupState,
    ): Boolean =
        groupManager
            .snapshot(nostrGroupId)
            ?.groupContext
            ?.toTlsBytes()
            ?.contentEquals(state.groupContext.toTlsBytes()) == true

    /**
     * Carry open convergence passes to their cutoff and resolve them.
     *
     * Runs only while some pass is open and returns as soon as none is, so a
     * quiet client does no periodic work at all — this is a carrier for work
     * already in flight, not a heartbeat.
     */
    suspend fun driveConvergenceToSettlement(pollMs: Long = CONVERGENCE_POLL_MS) {
        while (inboundProcessor.openConvergencePasses().isNotEmpty()) {
            delay(pollMs)
            inboundProcessor.settleDueConvergence().forEach { resolution ->
                Log.d("MarmotManager") {
                    "convergence settled group=${resolution.groupId.take(8)}… " +
                        "epoch=${resolution.canonicalEpoch} rewound=${resolution.rewound}"
                }
                // The chosen branch is canonical state now, and none of its Commits went through
                // ingest's CommitProcessed: derive its system rows and scan its leaves' post-quantum
                // keys here, or a key change on that branch raises no alert.
                try {
                    syncGroupSystemRows(resolution.groupId)
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    Log.w("MarmotManager", "Could not derive the settled state of ${resolution.groupId}", e)
                }
                // The device group's own branch lost: what it sent on it is owed again. Queuing
                // that fails when the host has let the outbox fill up; the items still go out on
                // the next broadcast, and the rest of this settlement (the disband decision below,
                // the other groups' resolutions) must not be skipped for it.
                if (resolution.rewound) {
                    try {
                        deviceGroups?.onDeviceGroupRewound(resolution.groupId)
                    } catch (e: Exception) {
                        currentCoroutineContext().ensureActive()
                        Log.w("MarmotManager", "Could not queue the small state the rewound device group ${resolution.groupId} owes", e)
                    }
                }
                // Settlement is the only moment a pending disband can be
                // decided: the branch is chosen, so the request has either won,
                // lost and needs regenerating, or become impossible. Doing it
                // here is what makes the request survive a losing branch
                // instead of being dropped with the pass.
                val outcome = resolveDisbandRequest(resolution.groupId)
                if (outcome != DisbandResolution.NOT_REQUESTED) {
                    Log.d("MarmotManager") {
                        "disband request for ${resolution.groupId.take(8)}… settled as $outcome"
                    }
                }
            }
        }
    }

    private fun startConvergenceSettler() {
        val runner = scope ?: return
        // One carrier at a time: every fork in a busy group would otherwise
        // start another, and they would all poll the same passes.
        if (!settlerRunning.compareAndSet(expect = false, update = true)) return
        runner.launch {
            try {
                // Re-check under the flag before releasing it. Between the loop
                // deciding it has nothing left and the flag being cleared, a new
                // pass can open and its startConvergenceSettler() lose the
                // compareAndSet — leaving an open pass with no carrier until
                // unrelated traffic happened to start another. Looping here
                // closes that window: whoever holds the flag keeps working until
                // a check finds nothing left AFTER the flag has been given up.
                do {
                    driveConvergenceToSettlement()
                    settlerRunning.value = false
                    if (inboundProcessor.openConvergencePasses().isEmpty()) break
                    // Something arrived in the gap. Take the flag again if it is
                    // still free; if another carrier got it first, it now owns
                    // the work and this one can stop.
                } while (settlerRunning.compareAndSet(expect = false, update = true))
            } catch (e: Exception) {
                settlerRunning.value = false
                throw e
            }
        }
    }

    private val settlerRunning = MutableStateFlow(false)

    /**
     * The group's effective lifecycle state.
     *
     * Two components track lifecycle for different reasons and neither is the
     * whole answer on its own: the publish gate owns the local-publish states
     * (`PendingPublish`, `Merging`), convergence owns `Recovering` and the two
     * terminal-ish states (`Disbanded`, `Unrecoverable`). Reading only the
     * publish gate — as this used to — meant a disbanded or unrecoverable
     * group still reported `Stable` and every outbound gate keyed on it
     * happily let work through.
     *
     * Terminal wins: a group that convergence has terminalized is terminal
     * regardless of what the publish gate is doing, because the publish that
     * gate is tracking can no longer be applied to anything.
     */
    suspend fun lifecycle(nostrGroupId: HexKey): GroupLifecycleState {
        val converged = inboundProcessor.groupLifecycle(nostrGroupId)
        if (converged == GroupLifecycleState.DISBANDED || converged == GroupLifecycleState.UNRECOVERABLE) {
            return converged
        }
        val publish = publishGate.lifecycle(nostrGroupId)
        return if (publish == GroupLifecycleState.STABLE) converged else publish
    }

    /**
     * Refuse outbound work a group's lifecycle does not permit.
     *
     * The check is here rather than at each call site because every outbound
     * path has the same answer: a `Disbanded` group takes no further work of
     * any kind, and an `Unrecoverable` one takes none until it is repaired —
     * encrypting against state we do not trust produces a message the group
     * will invalidate, which is worse than refusing.
     */
    private suspend fun requireOutboundAllowed(
        nostrGroupId: HexKey,
        what: String,
        ignoringGate: LocalOutboundGate? = null,
    ) {
        if (isReInitialized(nostrGroupId)) throw MarmotGroupReInitializedException(nostrGroupId)
        when (val state = lifecycle(nostrGroupId)) {
            GroupLifecycleState.DISBANDED -> {
                throw IllegalStateException("Group $nostrGroupId is disbanded; cannot $what")
            }

            GroupLifecycleState.UNRECOVERABLE -> {
                throw IllegalStateException(
                    "Group $nostrGroupId is unrecoverable locally; repair, restore or rejoin before you $what",
                )
            }

            else -> {
                Log.d("MarmotManager") { "$what allowed for ${nostrGroupId.take(8)}… in $state" }
            }
        }

        // A durable gate blocks outbound work without being a lifecycle state:
        // the member is still in the tree, the group is not terminal, and yet
        // nothing new may be sent. `Disbanding` is the one that matters here —
        // it survives a publish no relay took, so a group whose ending is still
        // pending must not accept messages in the meantime, which is exactly
        // the window where a member would otherwise keep talking into a
        // conversation an admin has already ended.
        val gate = publishGate.outboundGate(nostrGroupId)
        if (gate != null && gate != ignoringGate && gate.blocksOutbound) {
            throw IllegalStateException(
                when (gate) {
                    LocalOutboundGate.DISBANDING -> {
                        "Group $nostrGroupId is being disbanded; cannot $what until that resolves"
                    }

                    LocalOutboundGate.LEAVING -> {
                        "You are leaving group $nostrGroupId; cannot $what"
                    }

                    LocalOutboundGate.REMOVED -> {
                        "You are no longer a member of group $nostrGroupId; cannot $what"
                    }
                },
            )
        }
    }

    /**
     * The group's own relay list, as the recipient scope for a publish
     * obligation.
     *
     * Read from the group's canonical state rather than from a caller-supplied
     * list, so a commit's acknowledgement has to come from an endpoint the
     * GROUP names — the same set every other member is listening on.
     */
    fun groupRelays(nostrGroupId: HexKey): List<NormalizedRelayUrl> {
        val group = groupManager.getGroup(nostrGroupId) ?: return emptyList()
        // A current-profile group routes through `marmot.transport.nostr.routing.v1`
        // (`0x8004`); only a legacy group carries its relays in the `0xF2EE`
        // group-data extension. Reading just the legacy one left every
        // current-profile group with an empty recipient scope, so its commits
        // had nowhere to be acknowledged and never became canonical.
        val routed =
            group
                .currentGroupState()
                .routing
                ?.relays
                .orEmpty()
        val legacy = group.currentMarmotData()?.relays.orEmpty()
        return (routed + legacy).distinct().mapNotNull { RelayUrlNormalizer.normalizeOrNull(it) }
    }

    /**
     * Nuke all local Marmot state — every MLS group, every retained epoch
     * secret, every persisted KeyPackage bundle, every group's decrypted
     * message log, and every relay subscription. Does NOT publish any
     * leave/SelfRemove commits: the
     * reset path is specifically for recovering from corrupted or
     * unrecoverable local state where graceful teardown may be impossible.
     *
     * The caller is responsible for wiping any higher-level in-memory
     * structures (e.g. `MarmotGroupList`) and for re-publishing a fresh
     * KeyPackage once the reset completes, if the account is still active.
     */
    suspend fun resetAllState() {
        Log.w("MarmotManager") { "resetAllState(): wiping all Marmot local state for ${signer.pubKey.take(8)}…" }
        try {
            // What a leave drops for one group, for each: the decrypted log is
            // the plaintext of every message, and nothing would refer to it again.
            groupManager.clearAllState().forEach { forgetGroup(it) }
        } catch (e: Exception) {
            Log.w("MarmotManager", "resetAllState(): groupManager.clearAllState failed", e)
        }
        try {
            keyPackageRotationManager.clearAllState()
        } catch (e: Exception) {
            Log.w("MarmotManager", "resetAllState(): keyPackageRotationManager.clearAllState failed", e)
        }
        try {
            subscriptionManager.clear()
        } catch (e: Exception) {
            Log.w("MarmotManager", "resetAllState(): subscriptionManager.clear failed", e)
        }
        try {
            inboundProcessor.clearPendingCommits()
        } catch (e: Exception) {
            Log.w("MarmotManager", "resetAllState(): inboundProcessor.clearPendingCommits failed", e)
        }
    }

    /**
     * Leave a group: step down if this account is an admin, then propose the
     * SelfRemove.
     *
     * MIP-03 forbids an admin's SelfRemove, so an admin first commits an admin
     * set without itself. That commit must still leave an admin among the
     * members (admin depletion), so when no other listed admin is in the tree
     * the first other member, in leaf order, inherits the role. The step-down
     * is published here, because the SelfRemove is refused until it lands.
     *
     * The last member has nobody to commit a SelfRemove and may not propose
     * one as an admin, so it only drops its local state.
     *
     * The caller publishes [MarmotDeparture.selfRemove] to the group's relays.
     *
     * @throws IllegalStateException when this account is not a member, or no
     *   relay acknowledged the step-down (the account is still an admin and has
     *   not left).
     */
    suspend fun leave(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): MarmotDeparture {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        val me = signer.pubKey
        val others = memberPubkeys(nostrGroupId).map { it.pubkey }.filter { it != me }

        if (others.isEmpty()) {
            forgetGroup(nostrGroupId) {
                groupManager.removeGroupState(nostrGroupId)
            }
            return MarmotDeparture(stepDown = null, selfRemove = null)
        }

        val stepDown =
            if (me in view.adminPubkeys) {
                val admins = view.adminPubkeys.filter { it != me }
                val heirs = if (admins.any { it in others }) admins else admins + others.first()
                setGroupAdmins(nostrGroupId, heirs, relays).also {
                    check(!isGroupAdmin(nostrGroupId)) {
                        "No relay acknowledged the admin step-down for $nostrGroupId; not leaving"
                    }
                }
            } else {
                null
            }

        return MarmotDeparture(stepDown = stepDown, selfRemove = leaveGroup(nostrGroupId))
    }

    /**
     * Propose this account's SelfRemove and drop the group locally. Returns the
     * proposal to publish.
     *
     * Refused for an admin, which must step down first: [leave] does both.
     */
    suspend fun leaveGroup(nostrGroupId: HexKey): OutboundGroupEvent = leaveGroup(nostrGroupId) {}

    /**
     * Variant of [leaveGroup] that builds the signed proposal and passes it to [beforeRemove] before
     * deleting local MLS group state.
     *
     * [beforeRemove] runs while holding [MarmotInboundProcessor]'s global `welcomeResetLock`,
     * [nostrGroupId]'s ingest lock, and [MlsGroupManager]'s mutex; it MUST NOT re-enter Welcome
     * joins, `forgetGroup`, `resetGroup`, [MlsGroupManager], or inbound ingest for [nostrGroupId].
     */
    internal suspend fun leaveGroup(
        nostrGroupId: HexKey,
        beforeRemove: suspend (OutboundGroupEvent) -> Unit,
    ): OutboundGroupEvent {
        // leaveGroup() builds the framed standalone SelfRemove proposal
        // (PublicMessage{Proposal}) plus the pre-commit exporter key BEFORE
        // deleting local state or subscriptions, so outer encryption still
        // succeeds and callers can persist the outbox entry before teardown.
        lateinit var outboundEvent: OutboundGroupEvent
        forgetGroup(nostrGroupId) {
            groupManager.leaveGroup(nostrGroupId) { framedBytes, exporterKey ->
                outboundEvent =
                    outboundProcessor.buildCommitEvent(
                        nostrGroupId = nostrGroupId,
                        commitBytes = framedBytes,
                        exporterKey = exporterKey,
                    )
                beforeRemove(outboundEvent)
            }

            // A departure is a SelfRemove PROPOSAL, not a local commit: another
            // authorized member commits it, so the leaver has no pending state and
            // publish-before-apply does not bind here. What does bind is the
            // outbound gate — until the removal is realized, this client must not
            // start new group-state work it would have no standing to publish.
            publishGate.raiseGate(nostrGroupId, LocalOutboundGate.LEAVING)
        }
        return outboundEvent
    }

    /** Drop everything this manager holds for a group, optionally removing MLS state atomically under inbound teardown locks. */
    private suspend fun forgetGroup(
        nostrGroupId: HexKey,
        removeState: suspend () -> Unit = {},
    ) {
        inboundProcessor.forgetGroup(nostrGroupId) {
            removeState()
            subscriptionManager.unsubscribeGroup(nostrGroupId)
            forgetMediaKeys(nostrGroupId)
            moderationMutex.withLock {
                epochAdmins.remove(nostrGroupId)
                moderationVerdicts.remove(nostrGroupId)
            }
            staleLeafLock.withLock { staleLeafDeadlines.remove(nostrGroupId) }
            peerPqKeyPins?.forgetGroup(nostrGroupId)
        }
        try {
            messageStore?.delete(nostrGroupId)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to delete persisted messages for $nostrGroupId", e)
        }
    }

    /**
     * Persist a freshly decrypted inner event for restart recovery.
     * Marmot MLS application messages cannot be re-decrypted after the
     * ratchet advances, so the only way to restore them across app restarts
     * is to capture the plaintext at decryption time.
     */
    suspend fun persistDecryptedMessage(
        nostrGroupId: HexKey,
        innerEventJson: String,
        /**
         * The MLS epoch that delivered this payload, when the caller knows it.
         * The media key of an attachment and the admin set that authorizes a
         * removal are both those of the delivering epoch, not the group's
         * current one.
         */
        epoch: Long? = null,
    ) = persistDecryptedMessage(nostrGroupId, innerEventJson, Event.fromJsonOrNull(innerEventJson), epoch)

    /** [persistDecryptedMessage] for a caller that already parsed [innerEventJson] into [parsed]. */
    internal suspend fun persistDecryptedMessage(
        nostrGroupId: HexKey,
        innerEventJson: String,
        parsed: Event?,
        epoch: Long?,
        retentionSecondsOverride: Long? = null,
        propagateErrors: Boolean = false,
    ) {
        try {
            if (propagateErrors) {
                // Strict history imports persist metadata (epoch, media secret, authority, expiry)
                // BEFORE appending plaintext so a failed epoch/expiry write never leaves an
                // already-stored message marked incomplete without its required expiry.
                if (epoch != null && parsed != null) {
                    messageStore?.recordEpoch(nostrGroupId, parsed.id, epoch)
                    rememberMessageEpoch(nostrGroupId, parsed.id, epoch)
                    captureMediaSecret(nostrGroupId, epoch)
                    if (requiresSourceAuthority(parsed.kind)) {
                        decideAdminAction(nostrGroupId, parsed, epoch, propagateErrors = true)
                    }
                }
                parsed?.let {
                    pinExpiry(
                        nostrGroupId = nostrGroupId,
                        innerEvent = it,
                        sourceEpoch = epoch,
                        retentionSecondsOverride = retentionSecondsOverride,
                        propagateErrors = true,
                    )
                }
                messageStore?.appendMessage(nostrGroupId, innerEventJson)
            } else {
                messageStore?.appendMessage(nostrGroupId, innerEventJson)
                if (epoch != null && parsed != null) {
                    messageStore?.recordEpoch(nostrGroupId, parsed.id, epoch)
                    rememberMessageEpoch(nostrGroupId, parsed.id, epoch)
                    captureMediaSecret(nostrGroupId, epoch)
                    // Our own deletion or dismissal is decided the same way as a
                    // peer's: by the admin set of the epoch it was sent in.
                    if (requiresSourceAuthority(parsed.kind)) {
                        decideAdminAction(nostrGroupId, parsed, epoch, propagateErrors = false)
                    }
                }
                // Pinned here, at the moment the message enters the log, because
                // this is the last point at which the retention of its delivering
                // epoch is still the group's current retention.
                parsed?.let {
                    pinExpiry(
                        nostrGroupId = nostrGroupId,
                        innerEvent = it,
                        sourceEpoch = epoch,
                        retentionSecondsOverride = retentionSecondsOverride,
                        propagateErrors = false,
                    )
                }
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            if (propagateErrors) throw e
            Log.w("MarmotManager", "Failed to persist Marmot message for $nostrGroupId", e)
        }
    }

    /**
     * Strictly persists an imported [HistoryEvent] for [nostrGroupId], pinning expiry from the
     * wire-supplied [HistoryEvent.retention] when present (or falling back to [retentionForEpoch]
     * when omitted) and propagating store failures so the caller retains the delivery for retry.
     */
    internal suspend fun persistImportedHistoryEvent(
        nostrGroupId: HexKey,
        item: HistoryEvent,
    ) = persistDecryptedMessage(
        nostrGroupId = nostrGroupId,
        innerEventJson = item.event.toJson(),
        parsed = item.event,
        epoch = item.epoch,
        retentionSecondsOverride = item.retention,
        propagateErrors = true,
    )

    /**
     * The winning edit for every message a set of app events edits.
     *
     * Returns `target event id → replacement text`. Two rules do the work, and
     * both are read-side because a sender cannot be trusted to have applied
     * them:
     *
     * - **Authorship is by ACCOUNT.** Only the account that wrote a message may
     *   replace it. A second device of the same account holds a different leaf
     *   and may still edit its own account's words; any other account's edit is
     *   ignored outright, or every member could rewrite anyone.
     * - **The latest edit wins, with the event id breaking a tie.** Two devices
     *   of one account can stamp the same second, and without a deterministic
     *   rule two readers would render different text for the same message
     *   forever.
     *
     * [messages] is the group's decrypted app events — the originals and the
     * edits together, since an edit is only authorized against the message it
     * targets.
     */
    fun editOverlays(messages: List<Event>): Map<HexKey, String> {
        val authorOf = HashMap<HexKey, HexKey>(messages.size)
        val edits = HashMap<HexKey, MutableList<MarmotMessageEdit>>()
        // An edit its author retracted with a kind 5 no longer applies (MDK
        // skips those too), so the earlier edit, or the original, shows again.
        val retracted = deletedIds(messages)
        for (event in messages) {
            if (event.kind == MarmotAppEvent.KIND_EDIT) {
                if (event.id in retracted) continue
                val edit =
                    MarmotMessageEdit.fromAppEvent(MarmotAppEvent.fromEvent(event))
                        ?: continue
                edits.getOrPut(edit.targetId) { mutableListOf() }.add(edit)
            } else if (event.kind == ChatEvent.KIND) {
                // Only a kind-9 chat message can be edited; an edit naming a
                // reaction or any other app event has nothing to replace.
                authorOf[event.id] = event.pubKey
            }
        }
        val overlays = HashMap<HexKey, String>(edits.size)
        for ((targetId, candidates) in edits) {
            // An edit for a message this client does not hold is not applied.
            // It is not dropped as invalid either — the target may simply not
            // have arrived yet — it just has nothing to overlay.
            val originalAuthor = authorOf[targetId] ?: continue
            val authorized = candidates.filter { MarmotMessageEdit.isAuthorized(it, originalAuthor) }
            MarmotMessageEdit.selectOverlay(authorized)?.let { overlays[targetId] = it.replacement }
        }
        return overlays
    }

    /**
     * The current version of every agent item in [messages] that has one.
     *
     * Returns `first event id → current version` (a kind 1009 carrying the whole item
     * again), by [MarmotAgentVersions.current]: only the item's own author's ACCOUNT may
     * version it, a higher `v` wins, and a version its author retracted no longer counts.
     * An item whose first event is still current is absent. Unlike [editOverlays], the
     * version's tags replace the item's too, and it is not shown as an edit.
     */
    fun agentItemVersions(messages: List<Event>): Map<HexKey, Event> {
        val versions = HashMap<HexKey, MutableList<Event>>()
        for (event in messages) {
            if (event.kind != MarmotAppEvent.KIND_EDIT) continue
            val target = MarmotAgentVersions.targetOf(event) ?: continue
            versions.getOrPut(target) { mutableListOf() }.add(event)
        }
        if (versions.isEmpty()) return emptyMap()
        val retracted = deletedIds(messages)
        val result = HashMap<HexKey, Event>()
        for (event in messages) {
            if (event.kind != MarmotAgentItem.KIND) continue
            val candidates = versions[event.id] ?: continue
            MarmotAgentVersions.current(event, candidates, retracted)?.let { result[event.id] = it }
        }
        return result
    }

    /**
     * The rumor with which this account, as an agent, sends one version of an item: its kind
     * 1201 first event, or with [versionOf] (the first event's id) a kind 1009 version that
     * carries the whole item again with a higher `v`. [tags] are the item's own tags, without
     * the version's `e`. Null when receivers could not read it as an item.
     */
    suspend fun buildAgentItemRumor(
        tags: TagArray,
        content: String,
        versionOf: HexKey? = null,
    ): Event? {
        val kind = if (versionOf == null) MarmotAgentItem.KIND else MarmotAppEvent.KIND_EDIT
        val all = if (versionOf == null) tags else arrayOf(arrayOf("e", versionOf)) + tags
        val rumor =
            RumorAssembler.assembleRumor(
                signer.pubKey,
                eventTemplate<Event>(kind = kind, description = content) { all.forEach { add(it) } },
            )
        val readable =
            if (versionOf == null) MarmotAgentItem.fromFirstEvent(rumor) else MarmotAgentVersions.versionItem(rumor)
        return rumor.takeIf { readable != null }
    }

    /**
     * The kind-1202 rumor with which this account answers or controls [agent]: "Allow once",
     * "Stop". [detailsJson] is the request's `details` object (its `action` and fields) and
     * [item] the first event of the item it acts on, when it names one. Null when the agent
     * could not read it. It changes nothing by itself; the agent settles it.
     */
    suspend fun buildAgentRequestRumor(
        agent: HexKey,
        detailsJson: String,
        item: HexKey?,
        content: String,
    ): Event? {
        val tags = MarmotAgentRequest.tags(agent, detailsJson, item) ?: return null
        return RumorAssembler.assembleRumor(
            signer.pubKey,
            eventTemplate<Event>(kind = MarmotAgentRequest.KIND, description = content) {
                tags.forEach { add(it) }
            },
        )
    }

    /**
     * The ids of messages a kind:5 in [messages] retracted.
     *
     * Deletion is the mirror of [editOverlays] and follows the same authorship
     * rule, for the same reason: a retraction is authorized by Marmot ACCOUNT
     * identity, so a second device of the same account may retract its own
     * account's message and no other account's deletion is honoured. Without
     * that check any member could erase anyone's words by publishing a kind:5
     * naming them.
     *
     * A cross-author kind 5 is ignored. An admin removes someone else's
     * message with a kind 4891 instead, whose authority depends on the epoch
     * it was sent in, so it is decided by the group-scoped overload rather
     * than here.
     *
     * A deletion naming a message this client does not hold contributes
     * nothing: it is not invalid, the target may simply not have arrived yet,
     * and this is recomputed from the whole stored log on every read, so it
     * resolves as soon as the target lands.
     *
     * [messages] is the group's decrypted app events — the deletions and their
     * targets together, since a deletion is only authorized against the message
     * it names.
     */
    fun deletedIds(messages: List<Event>): Set<HexKey> {
        val authorOf = HashMap<HexKey, HexKey>(messages.size)
        val claims = ArrayList<Pair<HexKey, HexKey>>()
        for (event in messages) {
            // By kind, not by class: a caller may hold a rumor as a plain Event (decoded from a
            // MarmotAppEvent, say) rather than one EventFactory typed, and its deletions count alike.
            if (event.kind == DeletionRequestEvent.KIND) {
                for (targetId in event.taggedEventIds()) claims.add(targetId to event.pubKey)
            } else if (event.kind == MarmotAdminDeletion.KIND) {
                // Admin deletions are authorized per source epoch: see the
                // group-scoped deletedIds(nostrGroupId, messages).
            } else {
                authorOf[event.id] = event.pubKey
            }
        }
        val deleted = HashSet<HexKey>(claims.size)
        for ((targetId, deleter) in claims) {
            if (authorOf[targetId] == deleter) deleted.add(targetId)
        }
        return deleted
    }

    // ── Admin actions: deletions (kind 4891) and report dismissals (kind 1985) ─
    //
    // `features/content-moderation.md`: the sender must have been an active
    // admin in the event's authenticated SOURCE-epoch state. The current admin
    // list does not decide it, a later demotion does not revoke it, and pruning
    // source-epoch state must not undo it. So each epoch's admin set is kept as
    // the group passes through it, and each action's verdict is recorded once.

    /** The kinds whose effect depends on an admin's authority, as in MDK's `requires_source_authority`. */
    private fun requiresSourceAuthority(kind: Int): Boolean = kind == MarmotAdminDeletion.KIND || kind == MarmotReportDismissal.KIND

    /** True when [event] has the shape its kind requires to act at all. */
    private fun isWellFormedAdminAction(event: Event): Boolean =
        when (event.kind) {
            MarmotAdminDeletion.KIND -> MarmotAdminDeletion.targetOf(event) != null
            MarmotReportDismissal.KIND -> MarmotReportDismissal.reportIdsOf(event) != null
            else -> false
        }

    private val moderationMutex = Mutex()

    /** Group → (epoch → active admins), loaded from the store on first use. */
    private val epochAdmins = mutableMapOf<HexKey, MutableMap<Long, Set<HexKey>>>()

    /** Group → (admin action event id → authorized), loaded from the store on first use. */
    private val moderationVerdicts = mutableMapOf<HexKey, MutableMap<HexKey, Boolean>>()

    private suspend fun epochAdminsUnlocked(nostrGroupId: HexKey): MutableMap<Long, Set<HexKey>> =
        epochAdmins.getOrPut(nostrGroupId) {
            try {
                messageStore?.loadEpochAdmins(nostrGroupId)?.toMutableMap() ?: mutableMapOf()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w("MarmotManager", "Failed to read Marmot epoch admins for $nostrGroupId", e)
                mutableMapOf()
            }
        }

    private suspend fun moderationVerdictsUnlocked(nostrGroupId: HexKey): MutableMap<HexKey, Boolean> =
        moderationVerdicts.getOrPut(nostrGroupId) {
            try {
                messageStore?.loadModerationVerdicts(nostrGroupId)?.toMutableMap() ?: mutableMapOf()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w("MarmotManager", "Failed to read Marmot moderation verdicts for $nostrGroupId", e)
                mutableMapOf()
            }
        }

    /** Record the active admins of [nostrGroupId]'s current epoch, once per epoch. */
    private suspend fun captureEpochAdmins(nostrGroupId: HexKey) = moderationMutex.withLock { captureEpochAdminsUnlocked(nostrGroupId) }

    private suspend fun captureEpochAdminsUnlocked(nostrGroupId: HexKey) {
        val known = epochAdminsUnlocked(nostrGroupId)
        // One read under the commit lock: a commit rewrites the admin list before it moves the
        // epoch, and the record is first-write-wins, so a mid-commit read would file the next
        // epoch's admins under this one for good.
        val (epoch, admins) = groupManager.readGroup(nostrGroupId) { it.epoch to adminPubkeysOf(it).toSet() } ?: return
        if (known.containsKey(epoch)) return
        known[epoch] = admins
        try {
            messageStore?.recordEpochAdmins(nostrGroupId, epoch, admins)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to persist Marmot admins of epoch $epoch for $nostrGroupId", e)
        }
    }

    /**
     * Decide, once, whether [event] (a kind 4891 or 1985 delivered in [epoch]) may
     * act: well formed, and its author an active admin of that epoch. Anything that
     * cannot be proven, including an epoch whose admin set was never seen here,
     * is unauthorized. Only a decision is recorded: "the admins of that epoch are
     * unknown" is not one, so it is not frozen as a denial.
     */
    private suspend fun decideAdminAction(
        nostrGroupId: HexKey,
        event: Event,
        epoch: Long,
        propagateErrors: Boolean = false,
    ): Boolean =
        moderationMutex.withLock {
            val verdicts = moderationVerdictsUnlocked(nostrGroupId)
            verdicts[event.id]?.let { return@withLock it }
            if (epoch == currentEpoch(nostrGroupId)) captureEpochAdminsUnlocked(nostrGroupId)
            val admins = epochAdminsUnlocked(nostrGroupId)[epoch] ?: return@withLock false
            val authorized = isWellFormedAdminAction(event) && event.pubKey in admins
            if (propagateErrors) {
                messageStore?.recordModerationVerdict(nostrGroupId, event.id, authorized)
                verdicts[event.id] = authorized
            } else {
                verdicts[event.id] = authorized
                try {
                    messageStore?.recordModerationVerdict(nostrGroupId, event.id, authorized)
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    Log.w("MarmotManager", "Failed to persist the verdict of ${event.id} for $nostrGroupId", e)
                }
            }
            authorized
        }

    /**
     * The message a kind-4891 deletion removes, if it is well formed and its
     * author was an active admin of [nostrGroupId] in the deletion's SOURCE epoch.
     * Empty for anything else.
     *
     * White Noise sends 4891 instead of kind 5 whenever the deleter is an admin
     * (their own messages included), so without this an admin's deletion from
     * White Noise never reaches the conversation. The verdict was recorded when
     * the deletion was decrypted (or sent); on a restart replay it is read back,
     * so a later demotion cannot bring the deleted message back.
     */
    suspend fun adminRemovalTargets(
        nostrGroupId: HexKey,
        event: Event,
    ): List<HexKey> {
        val target = MarmotAdminDeletion.targetOf(event) ?: return emptyList()
        return if (isAuthorizedAdminAction(nostrGroupId, event)) listOf(target) else emptyList()
    }

    /**
     * The reports a kind-1985 dismissal labels dismissed, if it is well formed and
     * its author was an active admin of [nostrGroupId] in its SOURCE epoch. Empty
     * for anything else. A dismissal hides nothing and deletes nothing: it only
     * says those reports were reviewed. A named report that has not arrived yet
     * stays dismissed when it does.
     */
    suspend fun dismissedReportIds(
        nostrGroupId: HexKey,
        event: Event,
    ): List<HexKey> {
        val reportIds = MarmotReportDismissal.reportIdsOf(event) ?: return emptyList()
        return if (isAuthorizedAdminAction(nostrGroupId, event)) reportIds else emptyList()
    }

    /** The authority verdict this device holds for [eventId], a kind 4891 or 1985, or null when it decided none. */
    internal suspend fun moderationVerdict(
        nostrGroupId: HexKey,
        eventId: HexKey,
    ): Boolean? = moderationMutex.withLock { moderationVerdictsUnlocked(nostrGroupId)[eventId] }

    /**
     * An imported history's `grant` for [eventId] (`account-sync.md` "History bundles"): the recorded
     * verdict of its author's authority, kept like one this device decided. A verdict already held wins.
     */
    internal suspend fun recordImportedModerationVerdict(
        nostrGroupId: HexKey,
        eventId: HexKey,
        granted: Boolean,
    ) = moderationMutex.withLock {
        val verdicts = moderationVerdictsUnlocked(nostrGroupId)
        if (verdicts.containsKey(eventId)) return@withLock
        messageStore?.recordModerationVerdict(nostrGroupId, eventId, granted)
        verdicts[eventId] = granted
    }

    private suspend fun isAuthorizedAdminAction(
        nostrGroupId: HexKey,
        event: Event,
    ): Boolean {
        moderationMutex.withLock { moderationVerdictsUnlocked(nostrGroupId)[event.id] }?.let { return it }
        // No verdict yet: decide it now if this client knows the epoch that delivered it.
        val epoch = mediaKeyMutex.withLock { messageEpochsUnlocked(nostrGroupId)[event.id] } ?: return false
        return decideAdminAction(nostrGroupId, event, epoch)
    }

    /**
     * The ids of the messages in [messages] that were retracted: by their own
     * author's kind 5 (see [deletedIds]), or by an authorized kind-4891 admin
     * deletion whose target is a kind-9 chat message.
     */
    suspend fun deletedIds(
        nostrGroupId: HexKey,
        messages: List<Event>,
    ): Set<HexKey> {
        val deleted = deletedIds(messages).toHashSet()
        val chatIds = HashSet<HexKey>()
        for (event in messages) if (event.kind == ChatEvent.KIND) chatIds.add(event.id)
        for (event in messages) {
            if (event.kind != MarmotAdminDeletion.KIND) continue
            for (target in adminRemovalTargets(nostrGroupId, event)) {
                if (target in chatIds) deleted.add(target)
            }
        }
        return deleted
    }

    /**
     * The slice of canonical group state that kind:1210 rows are derived from,
     * or null when this client is not in the group.
     */
    fun groupSnapshot(nostrGroupId: HexKey): MarmotGroupSnapshot? {
        val group = groupManager.getGroup(nostrGroupId) ?: return null
        // Name and admins come from [groupView], not from the components
        // alone: a legacy group keeps both inside `0xF2EE`, and reading the
        // current profile's components there would report a nameless group
        // that never changes — so a rename would derive no row at all.
        val view = groupView(nostrGroupId)
        return MarmotGroupSnapshot.of(
            state = group.currentGroupState(),
            memberAccounts = memberPubkeys(nostrGroupId).map { it.pubkey },
            name = view?.name.orEmpty(),
            admins = view?.adminPubkeys.orEmpty(),
        )
    }

    /**
     * Derive the kind:1210 rows for whatever changed since this client last
     * looked, append them to the local log, and record the new baseline.
     *
     * System rows are synthesized from canonical group state, never received:
     * a row derived from an MLS-authenticated commit cannot be forged by one
     * member, and every client that applied the same commits derives the same
     * rows. A client MUST NOT wait for a 1210 *message* to learn that state
     * changed — one that arrives over the wire is an assertion by its sender,
     * not a derived fact.
     *
     * Diffing against a stored baseline rather than against the pre-commit
     * state in hand is what makes this safe to call at any time: it is
     * idempotent, it survives a restart mid-transition, and it cannot
     * double-write a row for a change it already described.
     *
     * The very first call on a group establishes the baseline and writes
     * nothing. Announcing every existing member as newly added would be a
     * timeline full of events that did not happen.
     */
    suspend fun syncGroupSystemRows(
        nostrGroupId: HexKey,
        /** The committer, when the caller knows it. An unattributed row is still true. */
        actor: HexKey? = null,
        /** Accounts the commit removed under their own SelfRemove ([selfRemoveSenders]): they left. */
        leavers: Set<HexKey> = emptySet(),
    ): List<MarmotSystemEvent> {
        // Every state change ends here, so the post-quantum pins are scanned here too.
        try {
            scanPqPins(nostrGroupId, PeerPqKeyPins.AlertSource.COMMIT)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Could not scan post-quantum keys in $nostrGroupId", e)
        }
        val store = messageStore ?: return emptyList()
        val current = groupSnapshot(nostrGroupId) ?: return emptyList()
        return try {
            val stored = store.loadGroupSnapshot(nostrGroupId)
            val baseline = stored?.let { MarmotGroupSnapshot.decode(it) }
            if (baseline == null) {
                store.recordGroupSnapshot(nostrGroupId, current.encode())
                return emptyList()
            }
            val rows = MarmotSystemRowDiff.diff(baseline, current, actor, leavers)
            val now = TimeUtils.now()
            for (row in rows) {
                // The row is attributed to the committer when there is one.
                // With no actor it is still attributed to somebody, because an
                // app event has a pubkey — this client, whose local derivation
                // it is.
                val appEvent = row.toAppEvent(actor ?: signer.pubKey, now)
                val json = appEvent.toJson().dropLast(1) + ",\"sig\":\"\"}"
                persistDecryptedMessage(nostrGroupId, json)
                // Surface it now as well as persisting it. Without this the
                // row appears only after a restart re-reads the log, which is
                // the wrong moment to learn that someone was removed.
                Event.fromJsonOrNull(json)?.let { onSystemRowDerived?.invoke(nostrGroupId, it) }
            }
            store.recordGroupSnapshot(nostrGroupId, current.encode())
            rows
        } catch (e: Exception) {
            Log.w("MarmotManager", "Failed to sync Marmot system rows for $nostrGroupId", e)
            emptyList()
        }
    }

    // ── Per-epoch media keys ─────────────────────────────────────────────────
    //
    // `features/encrypted-media.md` keys an attachment to the epoch of the
    // message that carries it. The MLS state keeps only the current epoch and a
    // few retained ones, so each epoch's media key is captured the first time a
    // message of that epoch is persisted, and read back by message id.

    private val mediaKeyMutex = Mutex()

    /** Group → (epoch → media key), loaded from the store on first use. */
    private val mediaSecretsByEpoch = mutableMapOf<HexKey, MutableMap<Long, ByteArray>>()

    /** Group → (inner event id → delivering epoch), loaded from the store on first use. */
    private val messageEpochs = mutableMapOf<HexKey, MutableMap<HexKey, Long>>()

    private suspend fun mediaSecretsUnlocked(nostrGroupId: HexKey): MutableMap<Long, ByteArray> =
        mediaSecretsByEpoch.getOrPut(nostrGroupId) {
            try {
                messageStore?.loadMediaSecrets(nostrGroupId)?.toMutableMap() ?: mutableMapOf()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w("MarmotManager", "Failed to read Marmot media keys for $nostrGroupId", e)
                mutableMapOf()
            }
        }

    private suspend fun messageEpochsUnlocked(nostrGroupId: HexKey): MutableMap<HexKey, Long> = messageEpochs.getOrPut(nostrGroupId) { storedEpochs(nostrGroupId).toMutableMap() }

    private suspend fun rememberMessageEpoch(
        nostrGroupId: HexKey,
        innerEventId: HexKey,
        epoch: Long,
    ) = mediaKeyMutex.withLock {
        messageEpochsUnlocked(nostrGroupId)[innerEventId] = epoch
    }

    private suspend fun forgetMediaKeys(nostrGroupId: HexKey) =
        mediaKeyMutex.withLock {
            mediaSecretsByEpoch.remove(nostrGroupId)
            messageEpochs.remove(nostrGroupId)
        }

    /**
     * Record [epoch]'s media key if this device still holds that epoch and has
     * not recorded it yet. Called while the message of that epoch is being
     * persisted, which is the latest moment the key is sure to be derivable.
     */
    private suspend fun captureMediaSecret(
        nostrGroupId: HexKey,
        epoch: Long,
    ) = mediaKeyMutex.withLock { mediaSecretAtUnlocked(nostrGroupId, epoch) }

    /** [epoch]'s media key: recorded, or derived now (and recorded) while the epoch is still held. */
    private suspend fun mediaSecretAtUnlocked(
        nostrGroupId: HexKey,
        epoch: Long,
    ): ByteArray? {
        val known = mediaSecretsUnlocked(nostrGroupId)
        known[epoch]?.let { return it }
        val secret = groupManager.mediaExporterSecretAt(nostrGroupId, epoch) ?: return null
        known[epoch] = secret
        try {
            messageStore?.recordMediaSecret(nostrGroupId, epoch, secret)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to persist the Marmot media key of epoch $epoch for $nostrGroupId", e)
        }
        return secret
    }

    /**
     * The media key that opens the attachments of [innerEventId]: the key of
     * the epoch that delivered (or sent) that message.
     *
     * A message whose epoch was never recorded (everything persisted before
     * epochs were tracked) falls back to the current epoch's key, which is what
     * every attachment used before. A message whose epoch is known but whose
     * key was neither captured nor is still held returns null: the current key
     * cannot open it, so offering it would only turn a clear "cannot decrypt"
     * into a corrupt download.
     */
    suspend fun mediaSecretForMessage(
        nostrGroupId: HexKey,
        innerEventId: HexKey,
    ): ByteArray? =
        mediaKeyMutex.withLock {
            val epoch = messageEpochsUnlocked(nostrGroupId)[innerEventId]
            when {
                epoch != null -> mediaSecretAtUnlocked(nostrGroupId, epoch)
                groupManager.getGroup(nostrGroupId) != null -> groupManager.mediaExporterSecret(nostrGroupId)
                else -> null
            }
        }

    /** [epoch]'s media secret of [nostrGroupId]: captured, or derived now while the epoch is held. */
    internal suspend fun mediaSecretAtEpoch(
        nostrGroupId: HexKey,
        epoch: Long,
    ): ByteArray? = mediaKeyMutex.withLock { mediaSecretAtUnlocked(nostrGroupId, epoch) }

    /**
     * The cipher that opens [reference], an attachment of [innerEventId] in [nostrGroupId]: under the
     * media secret of the epoch that carried it ([mediaSecretForMessage]), or, for a message a
     * linked sibling's history brought from an epoch this device never held, under the `file_key`
     * that history gave for it. Null when neither is at hand.
     */
    suspend fun mediaCipherForMessage(
        nostrGroupId: HexKey,
        innerEventId: HexKey,
        reference: EncryptedMediaReferenceV2,
    ): EncryptedMediaV2Cipher? {
        mediaSecretForMessage(nostrGroupId, innerEventId)?.let { return EncryptedMediaV2Cipher(it, reference) }
        return deviceGroups?.importedFileKey(nostrGroupId, reference.ciphertextSha256.toHexKey())?.let { EncryptedMediaV2Cipher.withFileKey(it, reference) }
    }

    /** Inner event id → delivering MLS epoch, for whatever the store kept. */
    suspend fun storedEpochs(nostrGroupId: HexKey): Map<String, Long> =
        try {
            messageStore?.loadEpochs(nostrGroupId) ?: emptyMap()
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to read Marmot message epochs for $nostrGroupId", e)
            emptyMap()
        }

    /**
     * Load all persisted inner event JSONs for a group, in append order.
     * Returns an empty list if no message store is configured or none exist.
     */
    suspend fun loadStoredMessages(nostrGroupId: HexKey): List<String> =
        try {
            val store = messageStore ?: return emptyList()
            // Prune before reading, so a restart cannot show a message that
            // expired while the app was closed. Filtering the read alone would
            // leave it on disk, and disk is the whole point: the ratchet moved
            // past the ciphertext long ago, so this store is the only copy.
            pruneExpiredMessages(nostrGroupId)
            store.loadMessages(nostrGroupId)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to load persisted messages for $nostrGroupId", e)
            emptyList()
        }

    /** What the message store holds of a group, for a history delivery. */
    internal class StoredHistory(
        val messages: List<String>,
        val epochs: Map<HexKey, Long>,
        val expiries: Map<HexKey, Long>,
    )

    /**
     * [loadStoredMessages], [storedEpochs] and [messageExpiries] in one read that throws when any of
     * them fails. A history must not be built on their empty fallbacks: no messages or epochs reads
     * as a chat with nothing to send, and no expiries sends disappearing messages without theirs.
     */
    internal suspend fun storedHistory(nostrGroupId: HexKey): StoredHistory {
        val store = messageStore ?: return StoredHistory(emptyList(), emptyMap(), emptyMap())
        pruneExpiredMessages(nostrGroupId)
        return StoredHistory(store.loadMessages(nostrGroupId), store.loadEpochs(nostrGroupId), store.loadExpiries(nostrGroupId))
    }

    /**
     * The group's disappearing-message duration in seconds, or 0 when off.
     *
     * Read from the current profile's `0x8005` component, falling back to a
     * legacy group's `0xF2EE` field — a legacy group carries the same setting
     * in the monolithic blob, and reading only the component would silently
     * treat every legacy group as having no expiry at all.
     */
    fun retentionSeconds(nostrGroupId: HexKey): Long {
        val fromComponent = groupState(nostrGroupId)?.retention?.disappearingMessageSecs
        if (fromComponent != null) return fromComponent.toLong()
        return groupMetadata(nostrGroupId)?.disappearingMessageSecs?.toLong() ?: 0L
    }

    /**
     * Pin when [innerEvent] stops being displayable, if this group expires
     * messages at all.
     *
     * Pinned at persist time and never recomputed, because the component says
     * a message keeps the retention of its OWN source epoch: a later change to
     * the setting must not shorten, extend, or restore the expiry of a message
     * that already exists.
     *
     * The base is the sender's own `created_at`, which the component
     * acknowledges is only as trustworthy as the MLS-authenticated sender —
     * expiry is advisory, not a deletion guarantee against a hostile member.
     */
    private suspend fun pinExpiry(
        nostrGroupId: HexKey,
        innerEvent: Event,
        sourceEpoch: Long?,
        retentionSecondsOverride: Long? = null,
        propagateErrors: Boolean = false,
    ) {
        val seconds = retentionSecondsOverride ?: retentionForEpoch(nostrGroupId, sourceEpoch)
        if (seconds <= 0L) return
        try {
            val expiresAt =
                if (innerEvent.createdAt > Long.MAX_VALUE - seconds) {
                    Long.MAX_VALUE
                } else {
                    innerEvent.createdAt + seconds
                }
            messageStore?.recordExpiry(nostrGroupId, innerEvent.id, expiresAt)
            nextExpiryLock.withLock { nextExpiry[nostrGroupId]?.let { nextExpiry[nostrGroupId] = minOf(it, expiresAt) } }
        } catch (e: Exception) {
            if (propagateErrors) {
                currentCoroutineContext().ensureActive()
                throw e
            }
            Log.w("MarmotManager", "Failed to pin expiry for ${innerEvent.id} in $nostrGroupId", e)
        }
    }

    /**
     * The retention that applied at [sourceEpoch] — the epoch that DELIVERED
     * the message — falling back to the group's current value.
     *
     * The distinction only shows up on a message decrypted late: a retained
     * candidate, or a replay after a restart, arrives under an epoch the group
     * has since moved past. Pinning it to today's setting is exactly what the
     * component forbids, so the recorded history wins whenever it has an entry
     * for that epoch. The fallback is not a shrug — a group whose setting never
     * changed has one value at every epoch, and that is the overwhelmingly
     * common case.
     */
    internal suspend fun retentionForEpoch(
        nostrGroupId: HexKey,
        sourceEpoch: Long?,
    ): Long {
        if (sourceEpoch != null) {
            try {
                messageStore?.loadEpochRetentions(nostrGroupId)?.get(sourceEpoch)?.let { return it }
            } catch (e: Exception) {
                Log.w("MarmotManager", "Failed to read epoch retentions for $nostrGroupId", e)
            }
        }
        return retentionSeconds(nostrGroupId)
    }

    /**
     * Write down what this group's retention is at its current epoch.
     *
     * Called wherever the epoch may just have advanced, so the history has an
     * entry before any message delivered under that epoch needs one.
     */
    suspend fun recordRetentionForCurrentEpoch(nostrGroupId: HexKey) {
        val store = messageStore ?: return
        val epoch = currentEpoch(nostrGroupId) ?: return
        try {
            store.recordEpochRetention(nostrGroupId, epoch, retentionSeconds(nostrGroupId))
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to record retention at epoch $epoch for $nostrGroupId", e)
        }
    }

    /**
     * Every pinned expiry in the group, keyed by inner event id.
     *
     * Messages with no entry never expire — either the group has no retention
     * policy or none applied at the epoch that delivered them.
     */
    suspend fun messageExpiries(nostrGroupId: HexKey): Map<HexKey, Long> =
        try {
            messageStore?.loadExpiries(nostrGroupId) ?: emptyMap()
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "Failed to read expiries for $nostrGroupId", e)
            emptyMap()
        }

    /**
     * Delete every message whose pinned expiry has passed.
     *
     * @return the inner event ids that were removed, so a front end can drop
     *   them from a conversation it is already showing rather than waiting for
     *   the next read.
     */
    suspend fun pruneExpiredMessages(
        nostrGroupId: HexKey,
        nowSecs: Long = TimeUtils.now(),
    ): Set<HexKey> {
        val store = messageStore ?: return emptySet()
        return try {
            val expiries = store.loadExpiries(nostrGroupId)
            val expired = expiries.filterValues { it <= nowSecs }.keys
            val next = expiries.values.filter { it > nowSecs }.minOrNull() ?: Long.MAX_VALUE
            nextExpiryLock.withLock { nextExpiry[nostrGroupId] = next }
            if (expired.isEmpty()) return emptySet()
            store.removeMessages(nostrGroupId, expired)
            Log.d("MarmotManager") { "expired ${expired.size} message(s) in ${nostrGroupId.take(8)}…" }
            onMessagesExpired?.invoke(nostrGroupId, expired)
            expired
        } catch (e: Exception) {
            Log.w("MarmotManager", "Failed to expire messages for $nostrGroupId", e)
            emptySet()
        }
    }

    /**
     * Per group, the earliest expiry still pending as the last prune and the pins since left it.
     * Absent means not known yet; [Long.MAX_VALUE] means none.
     */
    private val nextExpiry = HashMap<HexKey, Long>()
    private val nextExpiryLock = PlatformLock()

    /**
     * [pruneExpiredMessages], skipped while the group's earliest pending expiry is still ahead. The
     * ingest path calls it for every message, and a full prune reads the group's whole expiry
     * table, which made a catch-up batch quadratic.
     */
    internal suspend fun pruneExpiredMessagesIfDue(
        nostrGroupId: HexKey,
        nowSecs: Long = TimeUtils.now(),
    ) {
        val next = nextExpiryLock.withLock { nextExpiry[nostrGroupId] }
        if (next != null && next > nowSecs) return
        pruneExpiredMessages(nostrGroupId, nowSecs)
    }

    /**
     * Called for every message this client expires, so a front end can drop it
     * from a conversation that is already on screen.
     */
    var onMessagesExpired: ((nostrGroupId: HexKey, innerEventIds: Set<HexKey>) -> Unit)? = null

    /**
     * Remove ONE leaf — one device — from a group.
     *
     * To remove a person use [removeAccount]: an account with several devices
     * stays a member through every leaf this leaves behind
     * (`protocol-core/member-departure.md`, "Accounts with several devices").
     * Returns the commit GroupEvent to publish.
     */
    suspend fun removeMember(
        nostrGroupId: HexKey,
        targetLeafIndex: Int,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent =
        commitAndPublish(nostrGroupId, relays) {
            groupManager.stageRemoveMember(nostrGroupId, targetLeafIndex)
        }.event

    /**
     * Remove an account from a group: a Remove for EVERY current leaf with
     * that account identity, in one Commit, so the account is never left
     * partly removed (`protocol-core/member-departure.md`). When the account
     * is an admin, the same Commit drops it from the admin policy, as the
     * coupling rule in `app-components/admin-policy-v1.md` requires; a legacy
     * (MIP-era) group keeps its admin list in `0xF2EE` and is left as it was.
     *
     * Returns the commit GroupEvent to publish.
     */
    suspend fun removeAccount(
        nostrGroupId: HexKey,
        account: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        require(account != signer.pubKey) { "removeAccount: to leave a group use leave()" }
        val leaves = leafIndicesOf(nostrGroupId, account)
        require(leaves.isNotEmpty()) { "removeAccount: ${account.take(8)}… is not a member of $nostrGroupId" }
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        val admins =
            if (view.isCurrentProfile && account in view.adminPubkeys) {
                view.adminPubkeys.filter { it != account }
            } else {
                null
            }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageRemoveMembers(nostrGroupId, leaves, admins)
        }.event
    }

    /**
     * Remove other devices of THIS account from a group without admin
     * authority: a same-account Commit (`app-components/account-devices-v1.md`),
     * allowed only once the group requires `marmot.group.account-devices.v1`.
     * Use it to carry out the user's decision to drop a device, or a device's
     * own request (signing out).
     */
    suspend fun removeOwnAccountDevices(
        nostrGroupId: HexKey,
        leafIndices: Collection<Int>,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        require(leafIndices.isNotEmpty()) { "removeOwnAccountDevices: no devices named" }
        val group = groupManager.getGroup(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        check(AccountDevicesV1.isRequired(group.extensions)) {
            "removeOwnAccountDevices: the group does not require marmot.group.account-devices.v1"
        }
        val own = leafIndicesOf(nostrGroupId, signer.pubKey).toSet() - group.leafIndex
        require(own.containsAll(leafIndices)) { "removeOwnAccountDevices: every leaf must be another device of this account" }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageRemoveOwnAccountDevices(nostrGroupId, leafIndices)
        }.event
    }

    /**
     * Whether a KeyPackage can join [nostrGroupId] as it stands: it advertises
     * every app component the group requires (`foundation/key-packages.md`,
     * "Selection and lifecycle": an inviter MUST NOT select an incompatible
     * candidate). Pass it to `KeyPackageFetcher.fetchForInvite`. A group this
     * client does not hold accepts everything; the Add itself checks again.
     */
    fun inviteCompatibility(nostrGroupId: HexKey): (MlsKeyPackage) -> Boolean {
        val group = groupManager.getGroup(nostrGroupId) ?: return { true }
        val required = ComponentsList.supportedOrRequired(group.appDataDictionary()).toSet()
        // "Selection and lifecycle", step 2: only a candidate of the group's own ciphersuite.
        val suite = group.cipherSuite.id
        return { keyPackage -> keyPackage.cipherSuite == suite && AccountDevicesV1.advertised(keyPackage.leafNode.extensions).containsAll(required) }
    }

    /** Whether [nostrGroupId] requires `marmot.group.account-devices.v1`. */
    fun requiresAccountDevices(nostrGroupId: HexKey): Boolean = groupManager.getGroup(nostrGroupId)?.let { AccountDevicesV1.isRequired(it.extensions) } == true

    /**
     * Why the group cannot activate account-devices now, or null when it can
     * (`account-devices-v1.md`, "Activation in an existing group"). A
     * non-admin is told only that.
     */
    fun accountDevicesActivationBlocker(nostrGroupId: HexKey): String? {
        if (!isGroupAdmin(nostrGroupId)) return "only an admin can turn it on"
        return groupManager.accountDevicesActivationBlocker(nostrGroupId)
    }

    /**
     * Make the group require `marmot.group.account-devices.v1`, an admin's
     * explicit decision. Refused, with nothing published, while
     * [accountDevicesActivationBlocker] names a reason.
     */
    suspend fun requireAccountDevices(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent =
        commitAndPublish(nostrGroupId, relays) {
            groupManager.stageRequireAccountDevices(nostrGroupId)
        }.event

    /**
     * Update group metadata (name, description, etc.) via a GroupContextExtensions proposal.
     * Creates a GCE proposal, commits it, and returns the commit event to publish.
     *
     * RFC 9420 §12.1.7: a GroupContextExtensions proposal REPLACES the entire
     * extension list in GroupContext. Peers (notably mdk-core / whitenoise-rs)
     * reject welcomes whose GroupContext is missing the required-capabilities
     * extension, and strip metadata from groups whose context lacks the
     * MarmotGroupData extension. We therefore preserve every other existing
     * extension and overwrite only the slot we actually want to update.
     */
    suspend fun updateGroupMetadata(
        nostrGroupId: HexKey,
        metadata: MarmotGroupData,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val group =
            groupManager.getGroup(nostrGroupId)
                ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        // A current-profile group keeps its metadata in app components, changed
        // with AppDataUpdate (setGroupProfile, setGroupAdmins, ...). Writing the
        // legacy 0xF2EE extension into one would reorder its GroupContext
        // extensions, and MDK's own reorder (mdk#2253) already shows that two
        // implementations disagreeing on that order derive different epochs.
        check(!group.currentGroupState().isCurrentProfile) {
            "updateGroupMetadata is for legacy groups; group $nostrGroupId is on the current profile"
        }
        val preserved = group.extensions.filter { it.extensionType != MarmotGroupData.EXTENSION_ID_INT }
        val merged = preserved + metadata.toExtension()
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageUpdateGroupExtensions(nostrGroupId, merged)
        }.event
    }

    /**
     * A group's metadata read through whichever profile it actually uses.
     *
     * Every caller that wants a name, an admin list or an avatar wants this,
     * not [groupMetadata]: the legacy accessor returns null for every
     * current-profile group, so the UI, the CLI and the await verbs all showed
     * a blank name and an empty admin set for groups that were perfectly fine.
     */
    class GroupView(
        val name: String,
        val description: String,
        val adminPubkeys: List<HexKey>,
        val relays: List<String>,
        val image: MarmotGroupImage?,
        /**
         * The plain-https avatar (`0x8007`), or null when the group carries
         * none. Absent-but-present state reads as null here: a cleared avatar
         * and no avatar look identical to a renderer, and the difference only
         * matters to the codec.
         *
         * When this and [image] are both set, this one wins — see
         * [MarmotGroupState.preferredAvatar].
         */
        val avatarUrl: GroupAvatarUrlV1?,
        /** True when the group requires `0x8009` — see [MarmotGroupState.isCurrentProfile]. */
        val isCurrentProfile: Boolean,
    )

    /** The group's active admins: the current-profile admin policy, else the legacy extension's list. */
    private fun adminPubkeysOf(group: MlsGroup): List<HexKey> = group.currentGroupState().adminPolicy?.adminHexKeys ?: MarmotGroupData.fromExtensions(group.extensions)?.adminPubkeys.orEmpty()

    fun groupView(nostrGroupId: HexKey): GroupView? {
        val group = groupManager.getGroup(nostrGroupId) ?: return null
        val state = group.currentGroupState()
        val legacy = MarmotGroupData.fromExtensions(group.extensions)
        val image = state.image
        return GroupView(
            name = state.profile?.name?.takeIf { it.isNotEmpty() } ?: legacy?.name.orEmpty(),
            description = state.profile?.description?.takeIf { it.isNotEmpty() } ?: legacy?.description.orEmpty(),
            adminPubkeys = adminPubkeysOf(group),
            relays = state.routing?.relays ?: legacy?.relays.orEmpty(),
            image =
                when {
                    image?.imageHash != null -> {
                        MarmotGroupImage(
                            hash = image.imageHash.toHexKey(),
                            key = image.imageKey!!,
                            nonce = image.imageNonce!!,
                            scheme = MarmotGroupImage.Scheme.CURRENT_PROFILE,
                            mediaType = image.mediaType,
                        )
                    }

                    legacy?.hasImage() == true -> {
                        MarmotGroupImage(legacy.imageHash!!, legacy.imageKey!!, legacy.imageNonce!!, MarmotGroupImage.Scheme.MIP01)
                    }

                    else -> {
                        null
                    }
                },
            avatarUrl = state.avatarUrl?.takeIf { !it.isAbsent },
            isCurrentProfile = state.isCurrentProfile,
        )
    }

    /**
     * Rename a group, writing to whichever carrier the group actually uses.
     *
     * A current-profile group takes an `app_data_update` naming ONLY the
     * profile component, so a concurrent admin-policy change does not lose its
     * work to this one. A legacy group has no such separation — its single
     * `0xF2EE` extension is rewritten whole.
     */
    suspend fun setGroupProfile(
        nostrGroupId: HexKey,
        name: String,
        description: String,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        if (!view.isCurrentProfile) {
            val legacy =
                groupMetadata(nostrGroupId)
                    ?: throw IllegalStateException("Legacy group $nostrGroupId has no MarmotGroupData")
            return updateGroupMetadata(nostrGroupId, legacy.copy(name = name, description = description), relays)
        }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(
                nostrGroupId,
                GroupProfileV1.COMPONENT_ID,
                GroupProfileV1(name, description).encode(),
            )
        }.event
    }

    /**
     * Set the group's disappearing-message duration, in seconds. `0` disables.
     *
     * Admin-only, both here and at every peer. Changing it is explicitly a
     * mid-life operation the component allows, and it is NOT retroactive: each
     * message already pins the retention of the epoch that delivered it, so a
     * change from here only governs messages delivered by the epoch this
     * commit opens. [commitAndPublish] records the new value against that epoch
     * on confirmation, which is what later arrivals under it read.
     *
     * A legacy group carries the same setting inside the monolithic `0xF2EE`
     * blob, so it is rewritten whole there — with the MIP-01 spelling, where
     * "off" is an absent field rather than a zero.
     */
    suspend fun setMessageRetention(
        nostrGroupId: HexKey,
        disappearingMessageSecs: ULong,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        check(signer.pubKey in view.adminPubkeys) {
            "Only an admin of group $nostrGroupId can change its message retention"
        }
        if (!view.isCurrentProfile) {
            val legacy =
                groupMetadata(nostrGroupId)
                    ?: throw IllegalStateException("Legacy group $nostrGroupId has no MarmotGroupData")
            return updateGroupMetadata(
                nostrGroupId,
                legacy.copy(disappearingMessageSecs = disappearingMessageSecs.takeIf { it > 0uL }),
                relays,
            )
        }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(
                nostrGroupId,
                MessageRetentionV1.COMPONENT_ID,
                MessageRetentionV1(disappearingMessageSecs).encode(),
            )
        }.event
    }

    /**
     * Replace the group's admin set, writing to whichever carrier the group uses.
     *
     * Refuses an empty set. Both profiles reject a group with no admins — a
     * groupthat can never again change its own state is not a state anyone
     * can recover from, so the check belongs here rather than at each caller.
     */
    suspend fun setGroupAdmins(
        nostrGroupId: HexKey,
        admins: List<HexKey>,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        require(admins.isNotEmpty()) { "a Marmot group cannot be left with no admins" }
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        if (!view.isCurrentProfile) {
            val legacy =
                groupMetadata(nostrGroupId)
                    ?: throw IllegalStateException("Legacy group $nostrGroupId has no MarmotGroupData")
            return updateGroupMetadata(nostrGroupId, legacy.copy(adminPubkeys = admins), relays)
        }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(
                nostrGroupId,
                AdminPolicyV1.COMPONENT_ID,
                AdminPolicyV1.ofHex(admins).encode(),
            )
        }.event
    }

    /**
     * Commit whatever proposals are staged for this group, if any.
     *
     * The case that matters is a departing member's standalone `SelfRemove`
     * (MIP-03): the leaver cannot evict themselves — a proposal advances
     * nothing — so it sits in the pool until an authorized member commits it.
     * Until that happens the leaver is STILL IN THE TREE and still able to
     * decrypt everything the group sends, which is the opposite of what
     * leaving is for.
     *
     * Returns null when there is nothing staged, so a caller can drive this
     * unconditionally after ingest without checking first.
     */
    suspend fun commitPendingProposals(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent? {
        if (!groupManager.hasPendingProposals(nostrGroupId)) return null
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageCommit(nostrGroupId)
        }.event
    }

    /**
     * Commit a staged departure when this account may: the step [commitPendingProposals]
     * describes, driven from ingest.
     *
     * Nothing called it, so when a White Noise member left a group whose only admin was
     * this account, the SelfRemove sat in the pool forever: the leaver stayed in the tree
     * (still able to decrypt the group), and both apps kept listing them. Only admins
     * commit here, the authority MIP-03 gives; another admin committing the same
     * proposal at the same time is an ordinary fork that convergence settles. A failure
     * is logged, not thrown: it is follow-up work, and the proposal stays staged for the
     * next attempt.
     */
    suspend fun commitStagedProposalsIfAdmin(nostrGroupId: HexKey): OutboundGroupEvent? {
        val view = groupView(nostrGroupId) ?: return null
        if (signer.pubKey !in view.adminPubkeys) return null
        return try {
            commitPendingProposals(nostrGroupId)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w("MarmotManager") { "could not commit staged proposals for ${nostrGroupId.take(8)}…: ${e.message}" }
            null
        }
    }

    /**
     * Disband the group: write `marmot.group.lifecycle.v1` (`0x800c`) as
     * `disbanded` in a Commit every member replays.
     *
     * Disband is ABSORBING and irreversible. There is no un-disband commit and
     * no later branch that supersedes it — a replacement conversation is a new
     * MLS group with a new id. So this is deliberately the only writer of that
     * component, it refuses to run twice, and the caller is expected to have
     * confirmed with a human first.
     *
     * Only an admin may do it. The check is local *as well as* remote: peers
     * reject a non-admin's lifecycle change anyway, but a non-admin who got
     * this far would burn an epoch and desync themselves for a commit nobody
     * applies, which is a worse failure than an exception.
     *
     * Current profile only — MIP-01's `0xF2EE` blob has no lifecycle field, so
     * a legacy group genuinely cannot express "disbanded" and this refuses
     * rather than writing the state somewhere no peer reads.
     *
     * The commit takes the normal publish-before-apply path, so a disband that
     * no relay acknowledged does not terminalize the group locally either —
     * exactly the outcome we want, since a locally-disbanded group nobody else
     * heard about would be unreachable state.
     *
     * The Commit itself is not a bare lifecycle update: `group-lifecycle-v1.md`
     * fixes its whole shape — the lifecycle update, a full admin-policy
     * replacement naming only the committer, and a Remove for every other leaf
     * — and a peer rejects anything else as an unsupported lifecycle
     * transition. See [MlsGroupManager.stageDisband].
     */
    suspend fun disbandGroup(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        check(view.isCurrentProfile) {
            "Group $nostrGroupId is a legacy MIP-01 group and has no carrier for a lifecycle state"
        }
        check(signer.pubKey in view.adminPubkeys) {
            "Only an admin of group $nostrGroupId can disband it"
        }
        check(groupManager.getGroup(nostrGroupId)?.currentGroupState()?.isDisbanded != true) {
            "Group $nostrGroupId is already disbanded"
        }
        // requireOutboundAllowed also refuses an Unrecoverable group, which is
        // the point: disbanding from state we do not trust would publish a
        // terminal commit off a fork.
        requireOutboundAllowed(nostrGroupId, "disband the group", ignoringGate = LocalOutboundGate.DISBANDING)

        // The `Disbanding` gate goes up FIRST and durably. The request is the
        // irreversible thing a human authorized, and it has to outlive
        // everything that can go wrong after this line: a publish no relay
        // acknowledges, a crash, a restart, and a branch race this commit
        // loses. Raising it afterwards would leave the one window where a
        // crash loses the intent entirely and the next start offers the group
        // as ordinarily live.
        publishGate.raiseGate(nostrGroupId, LocalOutboundGate.DISBANDING)

        // The disband Commit is only valid when `0x800c` is ALREADY required in
        // the candidate parent, so a group that predates the component needs
        // the enablement Commit of its own first. Every group this client
        // creates requires it from epoch 0, so this is the older-group and
        // other-implementation path, not the common one.
        if (groupState(nostrGroupId)?.requires(GroupLifecycleV1.COMPONENT_ID) != true) {
            val enablement =
                commitAndPublish(nostrGroupId, relays, ignoringGate = LocalOutboundGate.DISBANDING) {
                    groupManager.stageEnableDisbanding(nostrGroupId)
                }
            check(enablement.confirmed) {
                "Could not enable disbanding on group $nostrGroupId: no relay acknowledged the enablement " +
                    "commit, so the group is unchanged and still live"
            }
        }

        val publication =
            commitAndPublish(nostrGroupId, relays, ignoringGate = LocalOutboundGate.DISBANDING) {
                groupManager.stageDisband(nostrGroupId)
            }
        // An unacknowledged publish is NOT a failed request any more. The
        // commit stays a retryable obligation and the gate keeps the request
        // alive across restarts, so this reports what happened instead of
        // throwing the intent away — the caller reads [isDisbanding] and
        // [lifecycle] to tell "ended" from "ending".
        if (!publication.confirmed) {
            Log.w("MarmotManager") {
                "disbandGroup($nostrGroupId): no relay acknowledged the commit — the request stays " +
                    "durable behind the Disbanding gate and retries with the obligation"
            }
        }

        // Start the carrier ourselves. Applying this Commit opened a bounded
        // convergence pass, and terminalization now happens only when that pass
        // SETTLES — but the settler is otherwise started by inbound traffic
        // that detected a fork, and this pass has neither. Without this the
        // group sits in `Recovering` behind its own `Disbanding` gate
        // indefinitely: nothing may be sent to it and it never ends. A front
        // end that drives settlement itself (the CLI does) would not notice;
        // the app would.
        startConvergenceSettler()
        return publication.event
    }

    /**
     * The epoch each pending disband request was last prepared against, so a
     * regeneration happens at most once per epoch. See [resolveDisbandRequest].
     */
    private val disbandPreparedEpoch = mutableMapOf<HexKey, Long>()

    /** True while an irreversible disband request for [nostrGroupId] is unresolved. */
    suspend fun isDisbanding(nostrGroupId: HexKey): Boolean = publishGate.outboundGate(nostrGroupId) == LocalOutboundGate.DISBANDING

    /**
     * Resolve a pending disband request against the branch convergence just
     * selected.
     *
     * Three outcomes, and the middle one is why this exists:
     *
     * - the selected branch carries the disband → the request succeeded. The
     *   gate comes down; `Disbanded` is already set by the engine, and it is
     *   absorbing, so nothing else is needed.
     * - an ACTIVE branch was selected → our Commit lost. The spec says an
     *   authorized client regenerates it against the selected state, which is
     *   what this does; the gate stays up meanwhile, so the group is not
     *   offered as ordinarily live between attempts.
     * - we are no longer an admin or no longer a member → the request has
     *   become impossible. It ends as a local failure with the gate cleared,
     *   rather than retrying forever against a group that will never accept it.
     *
     * "If any valid disband branch is selected, the request succeeds regardless
     * of which admin authored the selected Commit" — so this deliberately reads
     * the SELECTED STATE rather than tracking whether our own bytes won.
     */
    suspend fun resolveDisbandRequest(nostrGroupId: HexKey): DisbandResolution {
        if (!isDisbanding(nostrGroupId)) return DisbandResolution.NOT_REQUESTED

        if (groupManager.getGroup(nostrGroupId)?.currentGroupState()?.isDisbanded == true) {
            publishGate.clearGate(nostrGroupId)
            disbandPreparedEpoch.remove(nostrGroupId)
            return DisbandResolution.DISBANDED
        }

        val view = groupView(nostrGroupId)
        if (view == null || signer.pubKey !in view.adminPubkeys) {
            // Not an error worth throwing from a settlement loop: the group
            // outlived the requester's authority over it, which is a real
            // outcome the caller has to surface rather than retry.
            publishGate.clearGate(nostrGroupId)
            disbandPreparedEpoch.remove(nostrGroupId)
            Log.w("MarmotManager") {
                "disband request for $nostrGroupId is impossible: no longer an admin or no longer a member"
            }
            return DisbandResolution.IMPOSSIBLE
        }

        // Still pending and still authorized: regenerate against the selected
        // state. A commit still in flight is left alone — republishing the same
        // epoch twice is the fork this gate exists to prevent.
        //
        // The predicate is the PUBLISH gate's, deliberately, not [lifecycle]'s.
        // A group that has just settled a pass still reads `Recovering` from
        // the convergence engine — nothing resets that to `Stable` when a pass
        // ends — so gating on the reported lifecycle would mean never
        // regenerating anything, which is the whole feature. What actually
        // decides whether a new commit may be prepared is an unresolved publish
        // obligation, and that is what this asks about.
        if (!publishGate.canPrepareLocalCommit(nostrGroupId, LocalOutboundGate.DISBANDING)) {
            return DisbandResolution.PENDING
        }

        // ONE attempt per epoch. Regenerating opens a fresh convergence pass,
        // and settling that pass calls back here — so without this the two
        // spin against each other forever: settle, regenerate, settle,
        // regenerate, with the group's epoch stuck wherever the competing
        // branch left it. (MDK bounds the same loop the same way, with
        // `DisbandRequest.last_prepared_epoch`.)
        //
        // Waiting for a NEW epoch is also the right trigger on its merits: a
        // regeneration that would authenticate against the same parent as the
        // attempt that just lost is the same commit, and it would lose again.
        val epoch = currentEpoch(nostrGroupId)
        if (epoch != null && disbandPreparedEpoch[nostrGroupId] == epoch) return DisbandResolution.PENDING
        if (epoch != null) disbandPreparedEpoch[nostrGroupId] = epoch

        return try {
            commitAndPublish(
                nostrGroupId,
                groupRelays(nostrGroupId),
                ignoringGate = LocalOutboundGate.DISBANDING,
            ) { groupManager.stageDisband(nostrGroupId) }
            // Same reason as in [disbandGroup]: the regenerated Commit opens a
            // pass of its own that nothing else would carry to settlement.
            startConvergenceSettler()
            DisbandResolution.PENDING
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotManager", "could not regenerate the disband commit for $nostrGroupId", e)
            DisbandResolution.PENDING
        }
    }

    /** What [resolveDisbandRequest] concluded. */
    enum class DisbandResolution {
        /** No disband request is pending for this group. */
        NOT_REQUESTED,

        /** A disband branch was selected. The group is terminal. */
        DISBANDED,

        /** Still unresolved — regenerated, in flight, or waiting on a pass. */
        PENDING,

        /** The requester is no longer an admin or no longer a member. */
        IMPOSSIBLE,
    }

    /**
     * Fresh key material for a new avatar of [nostrGroupId], in the scheme that
     * group's carrier uses (see [MarmotGroupImage]). Encrypt with
     * [MarmotGroupImageUploadPlan.cipher], sign the Blossom upload with
     * [MarmotGroupImageUploadPlan.uploadSecretKey], and commit
     * [MarmotGroupImageUploadPlan.componentFor] the uploaded hash through
     * [setGroupImage].
     */
    fun planGroupImageUpload(
        nostrGroupId: HexKey,
        mediaType: String,
    ): MarmotGroupImageUploadPlan {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        return if (view.isCurrentProfile) MarmotGroupImageUploadPlan.currentProfile(mediaType) else MarmotGroupImageUploadPlan.mip01(mediaType)
    }

    /**
     * Set or clear the group avatar, writing to whichever carrier the group uses.
     *
     * [image] null clears it: the current profile removes the `0x8002`
     * component outright rather than storing an "absent" encoding, so a group
     * with no avatar carries no avatar state.
     */
    suspend fun setGroupImage(
        nostrGroupId: HexKey,
        image: GroupBlossomImageV1?,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        if (!view.isCurrentProfile) {
            val legacy =
                groupMetadata(nostrGroupId)
                    ?: throw IllegalStateException("Legacy group $nostrGroupId has no MarmotGroupData")
            val updated =
                if (image?.imageHash == null) {
                    legacy.withoutImage()
                } else {
                    legacy.withImage(
                        image.imageHash.toHexKey(),
                        image.imageKey!!,
                        image.imageNonce!!,
                        image.imageUploadKey!!,
                    )
                }
            return updateGroupMetadata(nostrGroupId, updated, relays)
        }
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(
                nostrGroupId,
                GroupBlossomImageV1.COMPONENT_ID,
                image?.encode(),
            )
        }.event
    }

    /**
     * Set or clear the group's plain-https avatar (`marmot.group.avatar-url.v1`).
     *
     * [avatar] null clears it by writing the canonical EMPTY state rather than
     * removing the component. That is the spec's own clear ("Clearing the
     * avatar sends the empty state"), and removal is not a free substitute for
     * it: a component MUST NOT be removed while `app_components` still lists it
     * as required, so a remove would only be legal in the same Commit that
     * stopped requiring it.
     *
     * There is no legacy carrier for this. MIP-01's `0xF2EE` blob had only the
     * encrypted-Blossom fields, so a legacy group genuinely cannot hold a URL
     * avatar and this refuses rather than silently writing somewhere else.
     */
    suspend fun setGroupAvatarUrl(
        nostrGroupId: HexKey,
        avatar: GroupAvatarUrlV1?,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        check(view.isCurrentProfile) {
            "Group $nostrGroupId is a legacy MIP-01 group and has no carrier for a URL avatar"
        }
        // Encode before staging: an invalid or non-normalizable URL should fail
        // the caller here, not halfway through building a Commit.
        val encoded = (avatar?.takeIf { !it.isAbsent } ?: GroupAvatarUrlV1.ABSENT).encode()
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(
                nostrGroupId,
                GroupAvatarUrlV1.COMPONENT_ID,
                encoded,
            )
        }.event
    }

    /**
     * Set or replace the group's encrypted-media policy (`0x800b`).
     *
     * The state is a FULL replacement, including both ordered lists — and
     * `default_blob_endpoints` order is the upload/fetch fallback priority, so
     * a caller reordering it is changing where the group uploads, not
     * reformatting it.
     *
     * Current profile only. The frozen v1 policy at `0x8008` is a different
     * component and MUST NOT be reinterpreted as v2, so there is no legacy
     * carrier to fall back to here.
     */
    suspend fun setEncryptedMediaPolicy(
        nostrGroupId: HexKey,
        policy: EncryptedMediaPolicyV2,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val view = groupView(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        check(view.isCurrentProfile) {
            "Group $nostrGroupId is a legacy MIP-01 group and has no carrier for an encrypted-media policy"
        }
        val encoded = policy.encode()
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageAppDataUpdate(nostrGroupId, EncryptedMediaPolicyV2.COMPONENT_ID, encoded)
        }.event
    }

    /** The group's media policy, or null when it carries none. */
    fun encryptedMediaPolicy(nostrGroupId: HexKey): EncryptedMediaPolicyV2? = groupState(nostrGroupId)?.encryptedMedia

    /**
     * Encrypt an attachment under the group's media secret
     * (`MLS-Exporter("marmot", "encrypted-media", 32)`).
     *
     * The secret is the CURRENT epoch's. `source_epoch` is deliberately not a
     * field of the reference: it is the epoch of the application message that
     * carries the tag, so a sender must publish the message in the same epoch
     * it encrypted under — which is what publishing right after this does.
     */
    fun encryptMedia(
        nostrGroupId: HexKey,
        plaintext: ByteArray,
        mediaType: String,
        filename: String,
    ): EncryptedMediaV2.EncryptionResult =
        EncryptedMediaV2.encrypt(
            plaintext = plaintext,
            mediaSecret = groupManager.mediaExporterSecret(nostrGroupId),
            mediaType = mediaType,
            filename = filename,
        )

    /**
     * [encryptMedia], with the epoch whose key it used, read together. Send the message carrying it
     * pinned to that epoch (`expectedEpoch` of [buildGroupMessage]): an upload takes long enough
     * for a commit to land in between, and the attachment would then go out in an epoch whose key
     * does not open it.
     */
    suspend fun encryptMediaForSend(
        nostrGroupId: HexKey,
        plaintext: ByteArray,
        mediaType: String,
        filename: String,
    ): EpochEncryptedMedia {
        val key = mediaUploadKey(nostrGroupId) ?: throw IllegalStateException("Not a member of group $nostrGroupId")
        return EpochEncryptedMedia(EncryptedMediaV2.encrypt(plaintext, key.mediaSecret, mediaType, filename), key.epoch)
    }

    /**
     * The current epoch's media key and that epoch, read together, for an uploader that encrypts
     * on its own. Pin the carrying message to [MediaUploadKey.epoch], as with [encryptMediaForSend].
     */
    suspend fun mediaUploadKey(nostrGroupId: HexKey): MediaUploadKey? =
        groupManager.readGroup(nostrGroupId) { group ->
            MediaUploadKey(group.exporterSecret("marmot", "encrypted-media".encodeToByteArray(), 32), group.epoch)
        }

    /** Decrypt an attachment a peer sent, verifying it is the file the reference names. */
    fun decryptMedia(
        nostrGroupId: HexKey,
        reference: EncryptedMediaReferenceV2,
        ciphertext: ByteArray,
        /**
         * The epoch that delivered the carrying message, when the caller knows
         * it. The media secret is per-epoch, so a message from an older epoch
         * does not open under the current one.
         */
        epochSecret: ByteArray? = null,
    ): ByteArray =
        EncryptedMediaV2.decrypt(
            ciphertext = ciphertext,
            mediaSecret = epochSecret ?: groupManager.mediaExporterSecret(nostrGroupId),
            nonce = reference.nonce,
            plaintextSha256 = reference.plaintextSha256,
            mediaType = reference.mediaType,
            filename = reference.filename,
        )

    /**
     * Build the kind:9 that carries an `encrypted-media-v2` attachment.
     *
     * The reference rides in an `imeta` tag; [caption] is the message body a
     * client without media support still reads. The locator URLs are the only
     * thing in the tag a server ever sees, and they name ciphertext.
     */
    suspend fun buildMediaMessage(
        nostrGroupId: HexKey,
        reference: EncryptedMediaReferenceV2,
        caption: String = "",
        persistOwn: Boolean = true,
        /** The epoch [reference] was encrypted in ([EpochEncryptedMedia.epoch]); see [buildGroupMessage]. */
        sourceEpoch: Long? = null,
    ): TextMessageBundle {
        val innerEvent = buildMediaRumor(reference, caption)
        val outbound = buildGroupMessage(nostrGroupId, innerEvent, sourceEpoch)
        if (persistOwn) persistDecryptedMessage(nostrGroupId, innerEvent.toJson(), outbound.epoch)
        return TextMessageBundle(outbound = outbound, innerEvent = innerEvent)
    }

    /** The inner kind:9 media rumor alone. See [buildTextRumor]. */
    suspend fun buildMediaRumor(
        reference: EncryptedMediaReferenceV2,
        caption: String = "",
    ): Event {
        val template =
            com.vitorpamplona.quartz.nip01Core.signers
                .eventTemplate<Event>(kind = 9, description = caption) {
                    addUnique(reference.toImetaTag())
                }
        return com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
            .assembleRumor<Event>(signer.pubKey, template)
    }

    // --- KeyPackage Management ---

    /**
     * Generate and build a KeyPackage event template for publishing.
     * Returns the signed KeyPackageEvent ready for publishing.
     */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun generateKeyPackageEvent(
        relays: List<NormalizedRelayUrl>,
        slotName: String = KeyPackageUtils.PRIMARY_SLOT,
        /**
         * Publish a current-profile KeyPackage, carrying the account identity
         * proof in its leaf.
         *
         * This is the decisive interop switch. A peer running the current
         * profile requires component `0x8009` and refuses a leaf without it, so
         * a legacy KeyPackage is simply not addable to a current-profile group
         * — which is what kept us uninvitable.
         */
        currentProfile: Boolean = true,
    ): KeyPackageEvent = mintKeyPackageEventForSlot(keyPackageRotationManager.getOrCreateSlotDTag(slotName), relays, currentProfile)

    /**
     * A new KeyPackage of [ciphersuite] in its slot of this device (`foundation/key-packages.md`,
     * "Devices and publication slots"): the primary slot for `0x0001`, else the secondary slot
     * derived from it. The primary must already list [ciphersuite]: publish it first
     * ([generateKeyPackageEvent], [replaceStaleKeyPackages]). A device linking with its strongest
     * suite names this one in its link request.
     */
    suspend fun generateKeyPackageEvent(
        relays: List<NormalizedRelayUrl>,
        ciphersuite: MlsCiphersuite,
    ): KeyPackageEvent {
        require(ciphersuite.id in supportedCiphersuites) { "ciphersuite ${ciphersuite.code} is not turned on" }
        val primary = keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)
        return mintKeyPackageEventForSlot(KeyPackageSlots.slotFor(primary, ciphersuite.id), relays, currentProfile = true)
    }

    /**
     * Mint, sign and index a KeyPackage for an already-resolved d-tag slot.
     *
     * Both the first publication and every rotation go through here, and that
     * is the point: a replacement minted any other way can end up on a
     * different protocol profile than the KeyPackage it replaces, which makes
     * the account uninvitable to peers that require the current one.
     */
    @OptIn(ExperimentalEncodingApi::class)
    private suspend fun mintKeyPackageEventForSlot(
        dTag: String,
        relays: List<NormalizedRelayUrl>,
        currentProfile: Boolean,
    ): KeyPackageEvent {
        val identity = signer.pubKey.hexToByteArray()
        val bundle =
            if (currentProfile) {
                keyPackageRotationManager.generateCurrentProfileKeyPackage(signer, dTag, keyPackageRotationManager.ciphersuiteOfSlot(dTag))
            } else {
                keyPackageRotationManager.generateKeyPackage(identity, dTag)
            }

        // Framed as an MLSMessage, never bare: `foundation/key-packages.md`
        // says a transport publication IS the framed message. The ref stays
        // over the INNER KeyPackage, which is what RFC 9420 MakeKeyPackageRef
        // hashes — framing the ref too would make our `i` tag disagree with
        // every other implementation's.
        val keyPackageBase64 = Base64.encode(KeyPackageUtils.frameKeyPackage(bundle.keyPackage))
        val keyPackageRef = bundle.keyPackage.reference().toHexKey()

        val template =
            if (currentProfile) {
                // Every id-list tag is derived from the KeyPackage itself.
                // They duplicate metadata already inside it, so writing them by
                // hand is a second source of truth — and a receiver that
                // compares them (MDK does, exactly) rejects the KeyPackage the
                // moment the two disagree.
                //
                // Deliberately no `relays` tag and no `encoding` tag.
                // `transports/nostr.md`: a KeyPackage is fetched from the
                // account's own NIP-65 write set, so repeating relays here
                // would be another drifting duplicate; and the binding forbids
                // an `encoding` tag outright, because a receiver that switched
                // decoders on one could be steered into a different parse of
                // the same bytes.
                KeyPackageEvent.buildCurrentProfileFrom(
                    keyPackage = bundle.keyPackage,
                    dTagSlot = dTag,
                )
            } else {
                KeyPackageEvent.build(
                    keyPackageBase64 = keyPackageBase64,
                    dTagSlot = dTag,
                    keyPackageRef = keyPackageRef,
                    relays = relays,
                )
            }

        val signed = signer.sign<KeyPackageEvent>(template)
        // Welcome receivers identify the consumed KeyPackage by its Nostr
        // event id (the MIP-02 "e" tag), not by the MLS reference hash, so
        // remember the mapping right after we know the signed event id.
        keyPackageRotationManager.recordPublishedEventId(dTag, signed.id)
        return signed
    }

    /**
     * Rotate consumed KeyPackage slots.
     * Returns list of KeyPackageEvents to publish.
     */
    suspend fun rotateConsumedKeyPackages(
        relays: List<NormalizedRelayUrl>,
        currentProfile: Boolean = true,
    ): List<KeyPackageEvent> {
        // A consumed slot of a suite this device turned off is deleted ([droppedCiphersuiteSlotDeletion]), not refilled.
        val pendingSlots = keyPackageRotationManager.pendingRotationSlots() - keyPackageRotationManager.slotsOfDroppedCiphersuites()
        if (pendingSlots.isEmpty()) return emptyList()

        // Same mint path as the first publication. MIP-00 makes us replace a
        // KeyPackage the moment a Welcome consumes it, so this runs right
        // after the first group we are ever invited to — minting the
        // replacement any other way would silently downgrade the only
        // KeyPackage on relays for us, and a peer that requires the current
        // profile refuses it and can never add us again.
        return pendingSlots.map { slot ->
            val signed = mintKeyPackageEventForSlot(slot, relays, currentProfile)
            keyPackageRotationManager.clearPendingRotation(slot)
            signed
        }
    }

    /**
     * Tell the manager that [event], a KeyPackage this manager minted, was
     * acknowledged by at least one relay.
     *
     * That is the "confirmed publication of a replacement" the KeyPackage
     * deletion bound counts from (`foundation/key-packages.md`): a consumed
     * last-resort KeyPackage displaced from the same slot keeps its private
     * keys for 24 hours from now, so a Welcome an inviter built from the old
     * publication still opens, and then they are deleted. Without this call a
     * retained key is bounded only by its `not_after`.
     */
    suspend fun confirmKeyPackagePublished(event: KeyPackageEvent) {
        val slot = event.dTag()
        if (slot.isEmpty()) return
        keyPackageRotationManager.confirmReplacementPublished(slot, event.id)
    }

    /**
     * Replace every active KeyPackage minted before this release supported its
     * current component set, and return the events to publish.
     *
     * `foundation/key-packages.md` (#439): a client SHOULD replace its published
     * KeyPackages when the component ids it supports change, so an inviter can
     * add it to a group that requires a newly supported component. The new
     * KeyPackage goes into the same slot, so it supersedes the old publication;
     * the old bundle stays retained (it was never consumed) until `not_after`.
     */
    suspend fun replaceStaleKeyPackages(relays: List<NormalizedRelayUrl>): List<KeyPackageEvent> {
        // A KeyPackage without the account's current post-quantum key is stale too (first run of a
        // release that carries 0x8011, or a lost seed). While the seed store cannot answer nothing
        // can be minted, so nothing is replaced.
        val pqKey =
            try {
                pqKeyPairOrNull()?.publicKey
            } catch (e: AccountPqSeedUnavailableException) {
                Log.w("MarmotManager", "KeyPackages not replaced: ${e.message}", e)
                return emptyList()
            }
        // A primary minted before a suite was turned on is stale too: its capabilities are what
        // pairs the new secondary slot with this device ("Devices and publication slots").
        val stale =
            keyPackageRotationManager.slotsAdvertisingLessThan(advertisedComponents) +
                keyPackageRotationManager.slotsWithStalePqKey(pqKey) +
                keyPackageRotationManager.slotsAdvertisingFewerCiphersuites() +
                // And one minted while a suite this device has since turned off was on: it would still
                // pair that suite's secondary slot with this device ("Stopping publication").
                keyPackageRotationManager.slotsAdvertisingDroppedCiphersuites() -
                // The slot of a suite turned off is deleted ([droppedCiphersuiteSlotDeletion]), never re-minted.
                keyPackageRotationManager.slotsOfDroppedCiphersuites()
        return stale.map { slot -> mintKeyPackageEventForSlot(slot, relays, currentProfile = true) } + generateSuiteKeyPackageEvents(relays)
    }

    /**
     * The NIP-09 deletion of every KeyPackage slot of a ciphersuite this device no longer runs (one
     * [supportedCiphersuites] dropped), signed; null when there is none. `foundation/key-packages.md`,
     * "Stopping publication": a device that stops supporting `cs` while signed in deletes
     * `derive_suite_slot(d_primary, cs)`, and [replaceStaleKeyPackages] omits `cs` from its next
     * primary KeyPackage. Publish it, then call [confirmDroppedCiphersuiteSlotsDeleted]; until then
     * the slots stay active and the next pass builds the deletion again.
     */
    suspend fun droppedCiphersuiteSlotDeletion(): DeletionRequestEvent? {
        val slots = keyPackageRotationManager.slotsOfDroppedCiphersuites()
        if (slots.isEmpty()) return null
        return signer.sign(
            eventTemplate<DeletionRequestEvent>(DeletionRequestEvent.KIND, "") {
                slots.sorted().forEach { add(arrayOf("a", "${KeyPackageEvent.KIND}:${signer.pubKey}:$it")) }
                add(arrayOf("k", KeyPackageEvent.KIND.toString()))
            },
        )
    }

    /**
     * A relay took [deletion] ([droppedCiphersuiteSlotDeletion]): the slots it names are no longer
     * published into. Their keys stay until each KeyPackage's `not_after`, since deletion does not
     * revoke a copy an inviter already fetched.
     */
    suspend fun confirmDroppedCiphersuiteSlotsDeleted(deletion: DeletionRequestEvent) {
        val prefix = "${KeyPackageEvent.KIND}:${signer.pubKey}:"
        val slots = deletion.tags.mapNotNull { tag -> tag.takeIf { it.size >= 2 && it[0] == "a" && it[1].startsWith(prefix) }?.get(1)?.removePrefix(prefix) }
        keyPackageRotationManager.retireSlots(slots.filter { it in keyPackageRotationManager.slotsOfDroppedCiphersuites() })
    }

    /**
     * Mint the first KeyPackage of each supported ciphersuite other than `0x0001` into its derived
     * secondary slot `derive_suite_slot(d_primary, cs)` (`foundation/key-packages.md`), once the
     * primary slot holds one; [replaceStaleKeyPackages] calls it. In a device group, a suite this
     * device's own leaf there does not list yet waits for a self-update that lists it
     * (`features/device-group.md`, "Slot announcements"): this commits one, and publishes the
     * suite's KeyPackage only after it went out.
     */
    suspend fun generateSuiteKeyPackageEvents(relays: List<NormalizedRelayUrl>): List<KeyPackageEvent> {
        val toFill = keyPackageRotationManager.secondarySlotsToFill()
        if (toFill.isEmpty()) return emptyList()
        val deviceGroupId = deviceGroups?.trust()?.trustedNostrGroupId?.takeIf { groupManager.isMember(it) }
        if (deviceGroupId != null && groupManager.ownLeafMissingCiphersuites(deviceGroupId).any { id -> toFill.keys.any { it.id == id } }) {
            val published =
                try {
                    commitAndPublish(deviceGroupId, groupRelays(deviceGroupId)) { groupManager.stageLeafRefresh(deviceGroupId, if (ownLeafPqStale(deviceGroupId)) ownLeafProofV3IfStale(deviceGroupId) else null) }.confirmed
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    Log.w("MarmotManager", "Could not list the new ciphersuites in the device group", e)
                    false
                }
            if (!published) return emptyList()
        }
        val listed = deviceGroupId?.let { id -> groupManager.ownLeafMissingCiphersuites(id) }.orEmpty()
        return toFill.filterKeys { it.id !in listed }.values.map { slot -> mintKeyPackageEventForSlot(slot, relays, currentProfile = true) }
    }

    // ── Post-quantum account identity (`account-identity-proof-v3.md`) ──

    /**
     * The account's post-quantum identity. Set, it is on: every KeyPackage, new group and refreshed
     * leaf carries a `0x8011` proof beside `0x8009`, and a founding Add whose invitees all carry one
     * makes the group require `0x8011` ([newGroupPqSelection]). The seed store fails closed: while it
     * cannot answer, nothing is minted (see [AccountPqIdentity]). Set it before the first KeyPackage.
     */
    var pqIdentity: AccountPqIdentity? = null
        set(value) {
            field = value
            keyPackageRotationManager.pqKeyPair = value?.let { id -> suspend { id.keyPair() } }
        }

    /**
     * Pins of peers' post-quantum keys ([PeerPqKeyPins]): KeyPackages and Welcomes that conflict
     * with a pin are refused or held, and Commits that change or drop a pinned key raise alerts.
     * Null pins nothing. Call its `restore()` before setting it.
     */
    var peerPqKeyPins: PeerPqKeyPins? = null
        set(value) {
            field = value
            inboundProcessor.welcomeAdmission = value?.let { pins -> { group, groupId -> admitWelcome(pins, group, groupId) } }
        }

    /** What a founding Add requires when every invitee carries a valid `0x8011`. */
    enum class NewGroupPqSelection {
        /** `{0x8011}`, the spec's SHOULD ("New group selection"): push v1 is then off in the group. */
        REQUIRE_PQ_WHEN_ALL_CARRY,

        /**
         * `{0x8009}` for a classical suite, as MDK's app does until push v2 is everywhere; a
         * post-quantum suite still takes `{0x8011}`.
         */
        KEEP_V2,
        ;

        companion object {
            /**
             * The selection every client starts with: [KEEP_V2], so a released White Noise (MDK before
             * 0.24, which publishes no `0x8011` proof, mdk#4210) can still be added to a classical group
             * founded alone or with Amethyst invitees only. Back to [REQUIRE_PQ_WHEN_ALL_CARRY] once
             * White Noise ships MDK 0.24. An admin can still require `0x8011` in a group later.
             */
            val DEFAULT = KEEP_V2
        }
    }

    @Volatile
    var newGroupPqSelection: NewGroupPqSelection = NewGroupPqSelection.DEFAULT

    /** The ids this client's leaves and KeyPackages advertise, `0x8011` included when [pqIdentity] is set. */
    val advertisedComponents: List<Int>
        get() = CurrentProfileGroupFactory.withPqAdvertisement(supportedComponents, pqIdentity != null)

    /** [group]'s ciphersuite, the one its leaves' `0x8011` proofs are bound under. */
    private fun suiteOf(group: MlsGroup): MlsCiphersuite = MlsCiphersuite.fromId(group.cipherSuite.id) ?: throw IllegalStateException("The group uses an unknown ciphersuite ${group.cipherSuite.id}")

    /** The keypair, or null with no [pqIdentity]; throws [AccountPqSeedUnavailableException] while the store cannot answer. */
    internal suspend fun pqKeyPairOrNull(): MlDsaKeyPair? = pqIdentity?.keyPair()

    private fun admitWelcome(
        pins: PeerPqKeyPins,
        group: MlsGroup,
        nostrGroupId: HexKey,
    ) {
        val suite = suiteOf(group)
        val leaves =
            group.members().mapNotNull { (index, leaf) ->
                val account = group.memberIdentityHex(index) ?: return@mapNotNull null
                PeerPqKeyPins.LeafObservation(index, account, verifiedPqHash(leaf, suite))
            }
        val conflicts = pins.welcomeConflicts(nostrGroupId, leaves)
        if (conflicts.isNotEmpty()) throw PeerPqKeyUnconfirmedException(conflicts)
    }

    /**
     * Suite + the whole leaf's hash → its verified key hash ("" for none), so a scan verifies each
     * proof once. The verdict reads the leaf's credential, its other proofs and its advertisement as
     * well as its `0x8011`, so the key covers all of it: a KeyPackage that copies another member's
     * signature key and `0x8011` under its own identity caches nothing for that member's leaf.
     */
    private val verifiedPqCache = LinkedHashMap<String, String>()
    private val verifiedPqCacheLock = PlatformLock()

    private fun verifiedPqHash(
        leaf: LeafNode,
        suite: MlsCiphersuite,
    ): HexKey? {
        if (AppDataDictionary.fromExtensions(leaf.extensions)?.get(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3) == null) return null
        val key = suite.code + ":" + sha256(TlsWriter().also { leaf.encodeTls(it) }.toByteArray()).toHexKey()
        verifiedPqCacheLock.withLock { verifiedPqCache[key] }?.let { return it.ifEmpty { null } }
        val hash = AccountIdentityProofs.verifiedPqPubKey(leaf, suite)?.let { AccountIdentityProofV3.pqPubKeyHash(it).toHexKey() }
        verifiedPqCacheLock.withLock {
            verifiedPqCache[key] = hash ?: ""
            if (verifiedPqCache.size > VERIFIED_PQ_CACHE_SIZE) verifiedPqCache.remove(verifiedPqCache.keys.first())
        }
        return hash
    }

    /** One member leaf's post-quantum standing, for group info. */
    class PqMemberStatus(
        val leafIndex: Int,
        val account: HexKey,
        /** SHA-256 of the leaf's verified `pq_pubkey`, null when it carries no valid `0x8011`. */
        val pqPubKeyHash: HexKey?,
        /** This device's pin for the account; null for none (and always for the own account). */
        val pin: PeerPqKeyPins.Pin?,
        /** Open alerts about this account in this group. */
        val alerts: List<PeerPqKeyPins.Alert>,
    ) {
        val matchesPin: Boolean get() = pin == null || pqPubKeyHash in pin
    }

    /** A group's post-quantum standing. */
    class PqGroupStatus(
        /** The proofs the group requires: `{0x8009}`, `{0x8009, 0x8011}` or `{0x8011}`. */
        val required: AccountIdentityProofs.ProofSet,
        val members: List<PqMemberStatus>,
        /** Accounts holding the group back from requiring `0x8011` (this device's own leaf excepted: the activation refreshes it). */
        val activationBlockers: List<HexKey>,
        /** Whether this device's account may require `0x8011` here. */
        val isAdmin: Boolean,
    )

    /** [nostrGroupId]'s post-quantum standing, null for a group this device is not in. */
    fun pqGroupStatus(nostrGroupId: HexKey): PqGroupStatus? {
        val group = groupManager.getGroup(nostrGroupId) ?: return null
        val pins = peerPqKeyPins
        val groupAlerts = pins?.alertsFor(nostrGroupId).orEmpty()
        val suite = suiteOf(group)
        val members =
            group.members().mapNotNull { (index, leaf) ->
                val account = group.memberIdentityHex(index) ?: return@mapNotNull null
                PqMemberStatus(
                    leafIndex = index,
                    account = account,
                    pqPubKeyHash = verifiedPqHash(leaf, suite),
                    pin = if (account == signer.pubKey) null else pins?.pinFor(account),
                    alerts = groupAlerts.filter { it.account == account },
                )
            }
        val blockers =
            if (MarmotProtocolProfile.isCurrent(group.extensions)) {
                groupManager.pqActivationBlockers(nostrGroupId, exceptOwnLeaf = pqIdentity != null)
            } else {
                emptyList()
            }
        return PqGroupStatus(AccountIdentityProofs.requiredBy(group.extensions), members, blockers, isGroupAdmin(nostrGroupId))
    }

    /** Pins and alerts for [nostrGroupId]'s current leaves; called after every change of its state. */
    private suspend fun scanPqPins(
        nostrGroupId: HexKey,
        source: PeerPqKeyPins.AlertSource,
    ) {
        val pins = peerPqKeyPins ?: return
        val group = groupManager.getGroup(nostrGroupId) ?: return
        val suite = suiteOf(group)
        val leaves =
            group.members().mapNotNull { (index, leaf) ->
                val account = group.memberIdentityHex(index) ?: return@mapNotNull null
                PeerPqKeyPins.LeafObservation(index, account, verifiedPqHash(leaf, suite))
            }
        val raised = pins.scanGroup(nostrGroupId, leaves, source)
        raised.forEach { Log.w("MarmotManager") { "post-quantum key ${it.kind} for ${it.account.take(8)}… in ${nostrGroupId.take(8)}…" } }
    }

    /**
     * Why [nostrGroupId] cannot require `0x8011` now, or null when it can: not an admin, not a
     * current-profile group, already required, no post-quantum identity here, or members whose leaf
     * carries no valid `0x8011` ([PqGroupStatus.activationBlockers]).
     */
    fun pqActivationBlocker(nostrGroupId: HexKey): String? {
        val group = groupManager.getGroup(nostrGroupId) ?: return "not a member"
        if (!isGroupAdmin(nostrGroupId)) return "only an admin can require post-quantum identities"
        if (!MarmotProtocolProfile.isCurrent(group.extensions)) return "the group is not on the current profile"
        if (AccountIdentityProofs.requiredBy(group.extensions).v3) return "the group already requires 0x8011"
        if (pqIdentity == null) return "this device has no post-quantum identity"
        val blockers = groupManager.pqActivationBlockers(nostrGroupId, exceptOwnLeaf = true)
        if (blockers.isNotEmpty()) return "${blockers.size} member(s) carry no valid post-quantum proof"
        return null
    }

    /**
     * Make [nostrGroupId] require `0x8011` (`account-identity-proof-v3.md`, "Enabling in an existing
     * group"), and drop `0x8009` from it too when [dropV2]. This device's leaf gets a fresh `0x8011`
     * in the same Commit when it does not already carry one for the current key. Admin only, and
     * refused with nothing published while [pqActivationBlocker] names a reason. Requiring `0x8011`
     * stops push v1 in the group: [MarmotPushCoordinator.forbidsV1].
     */
    suspend fun requirePostQuantumIdentity(
        nostrGroupId: HexKey,
        dropV2: Boolean = false,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent {
        val required = groupManager.getGroup(nostrGroupId)?.let { AccountIdentityProofs.requiredBy(it.extensions) }
        if (!(required?.v3 == true && dropV2 && required.v2)) {
            pqActivationBlocker(nostrGroupId)?.let { throw IllegalStateException("Cannot require post-quantum identities: $it") }
        }
        val ownProof = ownLeafProofV3IfStale(nostrGroupId)
        return commitAndPublish(nostrGroupId, relays) {
            groupManager.stageRequireAccountIdentityProofV3(nostrGroupId, dropV2, ownProof)
        }.event
    }

    /** A fresh `0x8011` for this device's leaf in [nostrGroupId] when it lacks one for the current key; null otherwise. */
    private suspend fun ownLeafProofV3IfStale(nostrGroupId: HexKey): ByteArray? {
        val keyPair = pqKeyPairOrNull() ?: return null
        val leaf = groupManager.ownLeaf(nostrGroupId) ?: return null
        val suite = suiteOf(groupManager.getGroup(nostrGroupId) ?: return null)
        val current = AccountIdentityProofs.verifiedPqPubKey(leaf, suite)
        if (current != null && current.contentEquals(keyPair.publicKey)) return null
        return AccountIdentityProofV3.create(signer, keyPair, suite, leaf.signatureKey).encode()
    }

    /**
     * Whether this device's leaf in [nostrGroupId] should get a new `0x8011`: it carries none, or
     * one for another key (the seed was lost or replaced). Uses only a key already loaded.
     */
    private fun ownLeafPqStale(nostrGroupId: HexKey): Boolean {
        val identity = pqIdentity ?: return false
        val key = identity.loadedPublicKey() ?: return false
        val group = groupManager.getGroup(nostrGroupId) ?: return false
        if (!MarmotProtocolProfile.isCurrent(group.extensions)) return false
        val leaf = groupManager.ownLeaf(nostrGroupId) ?: return false
        return AccountIdentityProofs.verifiedPqPubKey(leaf, suiteOf(group))?.contentEquals(key) != true
    }

    /** Whether this device's leaf carries a `0x8011` for another key than the current one. */
    private fun ownLeafPqKeyChanged(nostrGroupId: HexKey): Boolean {
        val key = pqIdentity?.loadedPublicKey() ?: return false
        val leaf = groupManager.ownLeaf(nostrGroupId) ?: return false
        val suite = suiteOf(groupManager.getGroup(nostrGroupId) ?: return false)
        val carried = AccountIdentityProofs.verifiedPqPubKey(leaf, suite) ?: return false
        return !carried.contentEquals(key)
    }

    // Held Welcomes: joined once the user confirms the new keys their trees show.
    private val heldWelcomes = LinkedHashMap<HexKey, suspend () -> MarmotIngestResult>()

    // The Welcome rumor (JSON) behind each held group, for [heldWelcomeStore].
    private val heldWelcomeRumors = LinkedHashMap<HexKey, String>()
    private val heldWelcomesLock = Mutex()
    private var heldWelcomesRestored = false

    private val heldWelcomeGroupsFlow = MutableStateFlow<Set<HexKey>>(emptySet())

    /**
     * Where held Welcomes outlive a restart. A relay `since` cursor moves past a wrap once it was
     * seen, and the wrap is not terminally ingested while held, so without it a restart could lose
     * the invite. The rumors are decrypted plaintext: the app encrypts the blob at rest.
     */
    @Volatile
    var heldWelcomeStore: MarmotHeldWelcomeStore? = null

    /** [heldWelcomeGroups] as a flow, for a screen. Filled from [heldWelcomeStore] by [restoreHeldWelcomes]. */
    val heldWelcomeGroupIds: StateFlow<Set<HexKey>> = heldWelcomeGroupsFlow.asStateFlow()

    internal suspend fun holdWelcome(
        nostrGroupId: HexKey,
        rumor: Event,
        retry: suspend () -> MarmotIngestResult,
    ) = heldWelcomesLock.withLock {
        restoreHeldWelcomesUnlocked()
        heldWelcomes[nostrGroupId] = retry
        heldWelcomeRumors[nostrGroupId] = rumor.toJson()
        heldWelcomeGroupsFlow.value = heldWelcomes.keys.toSet()
        persistHeldWelcomesUnlocked()
    }

    /** Loads the Welcomes held before a restart. Idempotent; the other held-Welcome calls run it too. */
    suspend fun restoreHeldWelcomes() = heldWelcomesLock.withLock { restoreHeldWelcomesUnlocked() }

    private suspend fun restoreHeldWelcomesUnlocked() {
        if (heldWelcomesRestored) return
        val store = heldWelcomeStore ?: return
        val bytes =
            try {
                store.load()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                // Retried at the next call; the Welcomes are still on the relays meanwhile.
                Log.w("MarmotManager", "Could not read the held Welcomes", e)
                return
            }
        heldWelcomesRestored = true
        val stored = decodeHeldWelcomes(bytes)
        for ((groupId, json) in stored) {
            if (groupId in heldWelcomes) continue
            heldWelcomes[groupId] = { reingestHeldWelcome(json) }
            heldWelcomeRumors[groupId] = json
        }
        heldWelcomeGroupsFlow.value = heldWelcomes.keys.toSet()
        // Held while the store could not be read: written now, beside the ones read back.
        if (!stored.keys.containsAll(heldWelcomeRumors.keys)) persistHeldWelcomesUnlocked()
    }

    private suspend fun persistHeldWelcomesUnlocked() {
        val store = heldWelcomeStore ?: return
        // Until the store was read, a save would replace the Welcomes held before the restart with
        // only this run's: they stay in memory, and the write after the first good read has them all.
        if (!heldWelcomesRestored) return
        try {
            store.save(encodeHeldWelcomes(heldWelcomeRumors))
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            // Kept in memory; the next change writes again.
            Log.w("MarmotManager", "Could not save the held Welcomes", e)
        }
    }

    /** A Welcome rumor [restoreHeldWelcomes] read back, through the ingest path it first took. */
    private suspend fun reingestHeldWelcome(json: String): MarmotIngestResult {
        val rumor =
            try {
                Event.fromJson(json)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                return MarmotIngestResult.Failure("a held Welcome does not parse: ${e.message}", e)
            }
        return when {
            rumor.kind == MarmotPqWelcomeV1.KIND -> ingestPqWelcome(rumor)
            rumor is WelcomeEvent -> ingestWelcome(rumor)
            else -> MarmotIngestResult.Failure("a held Welcome is kind ${rumor.kind}")
        }
    }

    /** Groups whose Welcome waits for the user to confirm a member's new post-quantum key. */
    suspend fun heldWelcomeGroups(): Set<HexKey> =
        heldWelcomesLock.withLock {
            restoreHeldWelcomesUnlocked()
            heldWelcomes.keys.toSet()
        }

    /** Try every held Welcome again; returns what each did. Those still conflicting stay held. */
    suspend fun retryHeldWelcomes(): Map<HexKey, MarmotIngestResult> {
        val pending =
            heldWelcomesLock.withLock {
                restoreHeldWelcomesUnlocked()
                heldWelcomes.toMap().also {
                    heldWelcomes.clear()
                    heldWelcomeGroupsFlow.value = emptySet()
                }
            }
        val results = LinkedHashMap<HexKey, MarmotIngestResult>()
        val failed = HashMap<HexKey, suspend () -> MarmotIngestResult>()
        try {
            for ((groupId, retry) in pending) {
                results[groupId] =
                    try {
                        retry()
                    } catch (e: Exception) {
                        currentCoroutineContext().ensureActive()
                        // Still held: the next retry tries it again.
                        failed[groupId] = retry
                        MarmotIngestResult.Failure("the held Welcome could not be retried: ${e.message}", e)
                    }
            }
        } finally {
            // One still held was put back by its own ingest; one that threw, or was not reached
            // before a cancellation, goes back as it was. The store then names only those.
            withContext(NonCancellable) {
                heldWelcomesLock.withLock {
                    for ((groupId, retry) in pending) {
                        if ((groupId in failed || groupId !in results) && groupId !in heldWelcomes) heldWelcomes[groupId] = retry
                    }
                    heldWelcomeGroupsFlow.value = heldWelcomes.keys.toSet()
                    heldWelcomeRumors.keys.retainAll(heldWelcomes.keys)
                    persistHeldWelcomesUnlocked()
                }
            }
        }
        return results
    }

    /**
     * The user confirmed [observedHash] as one of [account]'s post-quantum keys (null clears its
     * pins): it joins the account's pinned set, its alerts go, and every held Welcome is tried again.
     */
    suspend fun confirmPeerPqKey(
        account: HexKey,
        observedHash: HexKey?,
    ): Map<HexKey, MarmotIngestResult> {
        val pins = checkNotNull(peerPqKeyPins) { "post-quantum key pinning is off" }
        pins.confirm(account, observedHash)
        return retryHeldWelcomes()
    }

    // ── Stale own leaves (`app-components/README.md`, "Advertising support") ──

    /** Group → when this client replaces its stale leaf there, Unix seconds. */
    private val staleLeafDeadlines = mutableMapOf<HexKey, Long>()

    /** Group → when this client replaces its leaf there that carries an earlier `0x8011` key. */
    private val pqKeyChangeDeadlines = mutableMapOf<HexKey, Long>()

    /**
     * The window of the random delay before a leaf whose `0x8011` carries another key than the
     * current one is refreshed (the account's key was taken from the linking device, or the seed was
     * lost): MDK's self-update contention jitter, up to 15 minutes. Memory only, like the deadline it
     * draws. A front end that runs one process per command (`amy`) sets 0, since its next run draws a
     * fresh delay anyway.
     */
    @Volatile
    var pqKeyChangeRefreshWindowSecs: Long = PQ_KEY_CHANGE_REFRESH_WINDOW_SECS

    private val accountPqKeyAdoptedAtFlow = MutableStateFlow(0L)

    /**
     * When this device last took the account's post-quantum key from the device that linked it (kind
     * 478), Unix seconds; 0 for never in this run. The KeyPackages and leaves under the old key are
     * stale from then on ([replaceStaleKeyPackages], [refreshStaleLeaves]); an app collects this to
     * run both now rather than at its next timer. They are state-driven, so a restart finishes them.
     */
    val accountPqKeyAdoptedAt: StateFlow<Long> = accountPqKeyAdoptedAtFlow.asStateFlow()

    /** The device group took a kind 478 seed: everything under the old key is stale now. */
    internal fun onAccountPqKeyAdopted(now: Long) {
        accountPqKeyAdoptedAtFlow.value = now
    }

    /**
     * Whether a ReInit was committed in [nostrGroupId] (RFC 9420 section 11.2): the group is frozen,
     * nothing more is sent or committed in it, and marmot-kmp does not follow a ReInit into its
     * successor yet, so the chat is read-only. [MarmotGroupReInitializedException] is what a send
     * there throws.
     */
    fun isReInitialized(nostrGroupId: HexKey): Boolean = groupManager.getGroup(nostrGroupId)?.reInitPending != null

    private val staleLeafLock = Mutex()

    /**
     * Replace this client's leaf in every group where it advertises fewer
     * component ids than the client supports, once a per-group delay has passed.
     *
     * The spec asks for a delay drawn uniformly at random from a window that
     * starts when the stale leaf is noticed, so that a new release does not make
     * every member of a group commit at once; it SHOULD be several hours, and
     * this uses [LEAF_REFRESH_WINDOW_SECS]. When the delay ends the leaf is
     * replaced only if it is still stale: a commit of ours in the meantime that
     * already carried the new advertisement makes it unnecessary.
     *
     * Call it periodically (and at startup); each call is cheap when nothing is
     * due. Returns the groups whose leaf was refreshed.
     */
    suspend fun refreshStaleLeaves(
        now: Long = TimeUtils.now(),
        random: Random = Random.Default,
    ): List<HexKey> {
        // The same clock deletes retained KeyPackage keys whose 24-hour grace ran
        // out: nothing else runs on a long-lived client between two rotations.
        keyPackageRotationManager.pruneExpired()
        val due = mutableListOf<HexKey>()
        // Loads the post-quantum key, so a leaf without it counts as stale; unavailable, it does not.
        try {
            pqKeyPairOrNull()
        } catch (e: AccountPqSeedUnavailableException) {
            Log.w("MarmotManager", "Leaves not checked for post-quantum proofs: ${e.message}", e)
        }
        staleLeafLock.withLock {
            for (groupId in groupManager.activeGroupIds()) {
                // A reinitialized group takes no Commit (RFC 9420 section 11.2): nothing to refresh there.
                if (isReInitialized(groupId) || (groupManager.ownLeafMissingComponents(groupId).isEmpty() && !ownLeafPqStale(groupId))) {
                    staleLeafDeadlines.remove(groupId)
                    pqKeyChangeDeadlines.remove(groupId)
                    continue
                }
                // A leaf carrying a lost or replaced key (a seed taken from the linking device, kind 478)
                // goes after a short random delay, MDK's self-update jitter, so the devices of a group do
                // not all commit at once; a leaf that only lacks a component waits its longer window.
                val deadline =
                    if (ownLeafPqKeyChanged(groupId)) {
                        pqKeyChangeDeadlines.getOrPut(groupId) { now + random.nextLong(0, pqKeyChangeRefreshWindowSecs.coerceAtLeast(0) + 1) }
                    } else {
                        staleLeafDeadlines.getOrPut(groupId) { now + random.nextLong(0, LEAF_REFRESH_WINDOW_SECS + 1) }
                    }
                if (now >= deadline) due.add(groupId)
            }
        }
        val refreshed = mutableListOf<HexKey>()
        for (groupId in due) {
            if (groupManager.ownLeafMissingComponents(groupId).isEmpty() && !ownLeafPqStale(groupId)) continue
            try {
                val proof = if (ownLeafPqStale(groupId)) ownLeafProofV3IfStale(groupId) else null
                commitAndPublish(groupId, groupRelays(groupId)) { groupManager.stageLeafRefresh(groupId, proof) }
                staleLeafLock.withLock {
                    staleLeafDeadlines.remove(groupId)
                    pqKeyChangeDeadlines.remove(groupId)
                }
                refreshed.add(groupId)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                // Not fatal: the group may be gated (pending publish, leaving).
                // The deadline stays, so the next call tries again.
                Log.w("MarmotManager", "Could not refresh our leaf in $groupId", e)
            }
        }
        return refreshed
    }

    /**
     * Commit a self-update in [nostrGroupId] now: fresh path keys, and a leaf
     * that advertises every component this client supports (the advertisement
     * [refreshStaleLeaves] makes on its randomized schedule). The only shape a
     * non-admin may always commit.
     */
    suspend fun selfUpdate(
        nostrGroupId: HexKey,
        relays: List<NormalizedRelayUrl> = groupRelays(nostrGroupId),
    ): OutboundGroupEvent = commitAndPublish(nostrGroupId, relays) { groupManager.stageLeafRefresh(nostrGroupId) }.event

    /**
     * Check if KeyPackage rotation is needed.
     */
    suspend fun needsKeyPackageRotation(): Boolean = keyPackageRotationManager.needsRotation()

    /**
     * Check if there are active (locally generated) KeyPackages.
     * Returns true if at least one KeyPackage has been generated and not yet consumed.
     */
    suspend fun hasActiveKeyPackages(): Boolean = keyPackageRotationManager.hasActiveKeyPackages()

    /**
     * True when this install holds the private bundle for [event], a published
     * kind:30443 — i.e. whether an invite issued against it could be opened here.
     *
     * Two installs of the same account each mint their own random d-tag slot
     * ([KeyPackageRotationManager.getOrCreateSlotDTag]), so their KeyPackages
     * never replace one another and both sit on relays indefinitely. An
     * inviter then takes whichever has the highest `created_at`, and only the
     * install holding that bundle can open the resulting Welcome.
     *
     * Matched on the MLS KeyPackage reference, which is a hash over the
     * KeyPackage itself, and only on the Nostr event id when an event carries
     * no ref tag. The id route alone is not safe to answer this question:
     * [KeyPackageRotationManager.findBundleByEventId] resolves an id to a
     * *slot* and then returns whatever bundle occupies that slot now, so once
     * a slot has been regenerated it reports a stale id as still ours and we
     * would hide a warning about invites we can no longer open. The ref cannot
     * alias that way, and it is what the Welcome path matches on first.
     */
    suspend fun ownsKeyPackage(event: KeyPackageEvent): Boolean {
        val refHex = event.keyPackageRef()
        if (refHex != null) {
            return keyPackageRotationManager.findBundleByRef(refHex.hexToByteArray()) != null
        }
        return keyPackageRotationManager.findBundleByEventId(event.id) != null
    }

    /**
     * Check if a specific group membership exists.
     */
    fun isMember(nostrGroupId: HexKey): Boolean = groupManager.isMember(nostrGroupId)

    /**
     * Get all active group IDs.
     */
    fun activeGroupIds(): Set<HexKey> = groupManager.activeGroupIds()

    // --- Group Info ---

    /**
     * How many LEAVES the group has, one per member device. An account on two
     * devices counts twice; use [accountCount] for people.
     */
    fun memberCount(nostrGroupId: HexKey): Int = groupManager.getGroup(nostrGroupId)?.memberCount ?: 0

    /**
     * Get the member list for a group.
     * Returns leaf index and Nostr pubkey (extracted from BasicCredential) for each member.
     */
    fun memberPubkeys(nostrGroupId: HexKey): List<GroupMemberInfo> {
        val group = groupManager.getGroup(nostrGroupId) ?: return emptyList()
        return group.members().mapNotNull { (leafIndex, leafNode) ->
            val pubkey =
                when (val cred = leafNode.credential) {
                    is Credential.Basic -> cred.identity.toHexKey()
                    else -> null
                }
            if (pubkey != null) {
                GroupMemberInfo(leafIndex = leafIndex, pubkey = pubkey)
            } else {
                null
            }
        }
    }

    /**
     * Get the current epoch for a group.
     */
    fun groupEpoch(nostrGroupId: HexKey): Long? = groupManager.getGroup(nostrGroupId)?.epoch

    /**
     * Hex-encoded MLS group id for the group keyed by [nostrGroupId], or null if
     * that group is not locally known.
     *
     * Interop note: whitenoise-rs (and every mdk consumer) indexes groups by the
     * MLS GroupContext's groupId, NOT the MIP-01 nostr_group_id that we use as
     * the primary key internally. When a harness or external caller needs to
     * cross-reference a group with another client (e.g. the interop harness
     * calling `wn messages list <mls_id>`), it needs this translation.
     */
    fun mlsGroupIdHex(nostrGroupId: HexKey): HexKey? = groupManager.getGroup(nostrGroupId)?.groupId?.toHexKey()

    /**
     * Resolve the MLS leaf index for a member by Nostr pubkey, or null if that
     * pubkey isn't currently in the group.
     *
     * `removeMember` needs a leaf index; every caller (UI remove-member dialog
     * and CLI `group remove`) previously did its own pubkey→leaf lookup through
     * [memberPubkeys]. Centralised here so the scan lives in one place.
     */
    fun leafIndexOf(
        nostrGroupId: HexKey,
        pubKey: HexKey,
    ): Int? = memberPubkeys(nostrGroupId).firstOrNull { it.pubkey == pubKey }?.leafIndex

    /** Every leaf [pubKey]'s account holds in the group: one per device. */
    fun leafIndicesOf(
        nostrGroupId: HexKey,
        pubKey: HexKey,
    ): List<Int> = memberPubkeys(nostrGroupId).filter { it.pubkey == pubKey }.map { it.leafIndex }

    /**
     * The group's members as ACCOUNTS, each with its leaves, in leaf order of
     * each account's first leaf. Members, member counts, admin counts and
     * direct-chat detection are per account (`foundation/identity.md`,
     * "Devices"); [memberPubkeys] lists one row per leaf, so an account on two
     * devices appears twice there.
     */
    fun memberAccounts(nostrGroupId: HexKey): List<GroupAccountInfo> =
        memberPubkeys(nostrGroupId)
            .groupBy { it.pubkey }
            .map { (pubkey, leaves) -> GroupAccountInfo(pubkey, leaves.map { it.leafIndex }) }

    /** How many accounts are members, counting an account on several devices once. */
    fun accountCount(nostrGroupId: HexKey): Int = memberPubkeys(nostrGroupId).mapTo(HashSet()) { it.pubkey }.size

    /**
     * Get the MIP-04 media exporter secret for a group.
     * MLS-Exporter("marmot", "encrypted-media", 32)
     */
    fun mediaExporterSecret(nostrGroupId: HexKey): ByteArray = groupManager.mediaExporterSecret(nostrGroupId)

    /**
     * Get the MIP-01 group metadata from the MLS GroupContext extensions.
     * Returns null if the group doesn't exist or has no MarmotGroupData extension.
     */
    fun groupMetadata(nostrGroupId: HexKey): MarmotGroupData? {
        val group = groupManager.getGroup(nostrGroupId) ?: return null
        return MarmotGroupData.fromExtensions(group.extensions)
    }

    /**
     * The current profile's GroupContext components for a group, or null when
     * the group is unknown. A legacy group returns a state whose component
     * fields are all null — read [groupMetadata] for those.
     */
    fun groupState(nostrGroupId: HexKey): MarmotGroupState? = groupManager.getGroup(nostrGroupId)?.currentGroupState()

    /**
     * True once [MarmotDesyncDetector] has decided this member lost the group's epoch: it keeps
     * receiving commits it cannot apply. A front end shows the group as out of sync and offers
     * to rejoin. Read it on every refresh; the flag is raised and cleared by protocol events.
     */
    fun isDesynced(nostrGroupId: HexKey): Boolean = desync.isDesynced(nostrGroupId)

    companion object {
        /**
         * Length of the window a stale-leaf refresh is delayed into: 12 hours.
         * `app-components/README.md` asks for "at least several hours".
         */
        const val LEAF_REFRESH_WINDOW_SECS: Long = 12L * 60 * 60

        /** [pqKeyChangeRefreshWindowSecs]'s default: MDK's `POST_JOIN_CONTENTION_JITTER_MAX_MS`, 15 minutes. */
        const val PQ_KEY_CHANGE_REFRESH_WINDOW_SECS: Long = 15L * 60

        /** Verified `0x8011` results kept, so a group scan does not verify a leaf's proofs again. */
        private const val VERIFIED_PQ_CACHE_SIZE = 4096

        /** Stagings of a tree-by-reference Add before it falls back inline, when the group keeps moving during the upload. */
        private const val TREE_REFERENCE_ATTEMPTS = 2

        /**
         * Overlap window (seconds) subtracted from the newest persisted
         * message's createdAt when seeding a restored group's kind:445
         * subscription `since`. One day is generous: inner and outer events
         * are timestamped at the same send, so the window only needs to
         * absorb relay/system clock skew and out-of-order publishes.
         */
        internal val GROUP_EVENT_REFETCH_OVERLAP_SEC: Long = TimeUtils.ONE_DAY.toLong()

        /** Prefix of the inbound error for an app message no epoch here can open. */
        internal const val NO_CANONICAL_EPOCH_ERROR = "Application message decrypts on no canonical epoch"

        /**
         * How often the settler re-checks an open pass.
         *
         * A quarter of the quiescence window, so a pass that goes quiet settles
         * promptly without the poll itself becoming the thing that decides
         * timing. The pass's own monotonic deadlines decide when it closes;
         * this only decides how soon afterwards we notice.
         */
        internal const val CONVERGENCE_POLL_MS: Long = 250L
    }
}

/** What [MarmotManager.leave] produced. */
class MarmotDeparture(
    /** The admin-set commit that stepped this account down, already published. Null when it held no admin role. */
    val stepDown: OutboundGroupEvent?,
    /** The SelfRemove proposal for the caller to publish. Null when this account was the last member. */
    val selfRemove: OutboundGroupEvent?,
)

/**
 * Information about a member in a Marmot MLS group.
 */
data class GroupMemberInfo(
    val leafIndex: Int,
    val pubkey: HexKey,
)

/** One member account of a group and the leaves (devices) it holds there. */
data class GroupAccountInfo(
    val pubkey: HexKey,
    val leafIndices: List<Int>,
)

/**
 * Result of [MarmotManager.buildTextMessage]: the signed outer kind:445 event
 * to publish on group relays, plus the inner kind:9 event (for callers that
 * need the inner id to reference it in replies or reactions).
 */
data class TextMessageBundle(
    val outbound: OutboundGroupEvent,
    val innerEvent: Event,
)

/** An attachment encrypted for a group, and the epoch whose media key encrypted it. */
class EpochEncryptedMedia(
    val result: EncryptedMediaV2.EncryptionResult,
    val epoch: Long,
)

/** A group's media key for new uploads, and the epoch it belongs to. */
class MediaUploadKey(
    val mediaSecret: ByteArray,
    val epoch: Long,
)
