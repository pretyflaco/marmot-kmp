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
package com.vitorpamplona.marmot

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyPins
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyUnconfirmedException
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobs
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
import com.vitorpamplona.marmot.features.ratchetTreeReference.WelcomeInspection
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.groups.MarmotAlreadyMemberException
import com.vitorpamplona.marmot.groups.MlsGroupManager
import com.vitorpamplona.marmot.groups.selfRemoveSenders
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageRotationManager
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.marmot.mip03GroupMessages.GroupEventEncryption
import com.vitorpamplona.marmot.protocolCore.ConvergenceAdmission
import com.vitorpamplona.marmot.protocolCore.ConvergenceResolution
import com.vitorpamplona.marmot.protocolCore.ConvergenceStatus
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.marmot.protocolCore.MarmotConvergenceEngine
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.framing.ContentType
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.PrivateMessage
import com.vitorpamplona.mls.framing.PublicMessage
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.Welcome
import com.vitorpamplona.quartz.marmot.mip02Welcome.WelcomeEvent
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.verifyId
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Result of processing an inbound GroupEvent (kind:445).
 */
sealed class GroupEventResult {
    /**
     * An application message was decrypted successfully.
     * The [innerEventJson] contains the raw JSON of the inner Nostr event
     * (e.g., kind:9 chat, kind:7 reaction).
     */
    data class ApplicationMessage(
        val groupId: HexKey,
        val innerEventJson: String,
        val senderLeafIndex: Int,
        val epoch: Long,
    ) : GroupEventResult() {
        /**
         * [innerEventJson] as an [Event], parsed once however many steps of the
         * pipeline read it; null when it is not event-shaped.
         */
        val innerEvent: Event? by lazy { Event.fromJsonOrNull(innerEventJson) }
    }

    /**
     * A Commit was processed, advancing the group epoch.
     */
    data class CommitProcessed(
        val groupId: HexKey,
        val newEpoch: Long,
        /**
         * The accounts this Commit removed because their own `SelfRemove` was in the pool it
         * swept: they left, nobody removed them. Empty when the Commit swept none, and for a
         * Commit whose pre-state was not at hand.
         */
        val departedBySelfRemove: Set<HexKey> = emptySet(),
    ) : GroupEventResult()

    /**
     * A Commit was received but is pending conflict resolution.
     * Multiple commits arrived for the same epoch.
     */
    data class CommitPending(
        val groupId: HexKey,
        val epoch: Long,
        /** True when this commit forked the group and opened a convergence pass. */
        val forkDetected: Boolean = false,
    ) : GroupEventResult()

    /**
     * The event was already processed (duplicate).
     */
    data class Duplicate(
        val groupId: HexKey,
    ) : GroupEventResult()

    /**
     * The outer ChaCha20-Poly1305 layer could not be decrypted with the
     * current-epoch exporter key or any retained prior-epoch key.
     *
     * This is the expected outcome whenever a member receives a kind:445
     * from an epoch before they joined (via Welcome). Per MLS forward
     * secrecy, the new member never held those keys, so the bytes are
     * unreadable to them — and that is by design, not an error. Callers
     * should surface this at DEBUG, not WARN.
     *
     * An application message from an epoch older than mls-kmp keeps receiver
     * data for (`MlsGroup.RETAIN_EPOCHS` former epochs) is reported the same
     * way, even when its outer layer peels. The outer keys are kept for
     * [MlsGroupManager.EPOCH_RETENTION_WINDOW] epochs, MDK's lookback, so a
     * Commit that old still reaches convergence; mls-kmp keeps the same five
     * from 1.5.1 on (four before), and with an older engine a message in the gap
     * can no more be opened than one from before the join.
     */
    data class UndecryptableOuterLayer(
        val groupId: HexKey,
        val retainedEpochCount: Int,
    ) : GroupEventResult()

    /**
     * A standalone Proposal (currently only `SelfRemove`) was decoded,
     * verified, and staged in the group's pending-proposals pool. The
     * group epoch did not advance — the proposal is dormant until a
     * subsequent Commit references it by hash.
     */
    data class ProposalStaged(
        val groupId: HexKey,
        val senderLeafIndex: Int,
    ) : GroupEventResult()

    /**
     * An app payload that decrypted only on a losing candidate branch.
     *
     * `protocol-core/inbound-processing.md` is explicit that this is NOT a
     * delivery — rendering it would show the application a message the
     * canonical state contradicts. It is still protocol input: if it passed
     * the payload checks it counted as an app-payload witness for the branch
     * it decrypted on, which is how convergence can prefer a branch members
     * actually used.
     */
    data class AppMessageOnCandidateBranch(
        val groupId: HexKey,
        val branchStateId: String,
        val epoch: Long,
        /** True when it passed the payload checks and was counted as a witness. */
        val countedAsWitness: Boolean,
    ) : GroupEventResult()

    /**
     * The group's lifecycle state refuses this input outright.
     *
     * `Disbanded` is absorbing — no later branch supersedes a terminalized
     * disband, so there is nothing a subsequent kind-445 could do but be
     * retained forever. `Unrecoverable` means this client cannot safely apply
     * more traffic until it repairs, restores or rejoins; retaining input
     * against material we no longer trust is how a client talks itself into
     * settling for a state it should have refused.
     */
    data class RefusedByLifecycle(
        val groupId: HexKey,
        val lifecycle: GroupLifecycleState,
    ) : GroupEventResult()

    /**
     * The event could not be processed.
     */
    data class Error(
        val groupId: HexKey?,
        val message: String,
        val cause: Exception? = null,
    ) : GroupEventResult()
}

/**
 * Result of processing a Welcome message (kind:444 inside kind:1059).
 */
sealed class WelcomeResult {
    /**
     * Successfully joined a group via Welcome.
     */
    data class Joined(
        val nostrGroupId: HexKey,
        val needsKeyPackageRotation: Boolean,
    ) : WelcomeResult()

    /**
     * The Welcome was for a group we're already a member of — benign replay.
     *
     * Happens after an app restart: the gift-wrapped Welcome (kind:1059) is
     * still sitting on the relay and gets redelivered, but the KeyPackage
     * bundle it referenced was already consumed and marked. Rather than
     * logging a noisy "No matching KeyPackageBundle" error, we detect the
     * replay up front by checking `groupManager.isMember(hintNostrGroupId)`
     * and return this result. Callers should log at DEBUG.
     */
    data class AlreadyJoined(
        val nostrGroupId: HexKey,
    ) : WelcomeResult()

    /**
     * The Welcome was not joined because a member of its tree presents a post-quantum account key
     * other than the one this device pinned (`account-identity-proof-v3.md`, "Post-quantum key
     * pinning"). The KeyPackage is untouched: once the user confirms the new keys the same Welcome
     * joins ([com.vitorpamplona.marmot.client.MarmotManager.retryHeldWelcomes]).
     */
    data class HeldForPqKeyConfirmation(
        val nostrGroupId: HexKey,
        val accounts: List<HexKey>,
        val alerts: List<PeerPqKeyPins.Alert> = emptyList(),
    ) : WelcomeResult()

    /**
     * The Welcome could not be processed.
     */
    data class Error(
        val message: String,
        val cause: Exception? = null,
    ) : WelcomeResult()
}

/**
 * Processes inbound Marmot events from relays.
 *
 * Handles:
 * - **GroupEvent (kind:445):** Outer ChaCha20 decrypt → MLS decrypt →
 *   extract inner Nostr event or process Commit
 * - **WelcomeEvent (kind:444):** After NIP-59 unwrap reveals a kind:444,
 *   extract welcome bytes and join the group via MlsGroupManager
 *
 * This class coordinates between [GroupEventEncryption] (outer layer),
 * [MlsGroupManager] (MLS engine), and [MarmotConvergenceEngine] (fork
 * resolution).
 *
 * ## Same-epoch conflicts
 *
 * Competing commits are resolved by `protocol-core/convergence.md`: a bounded
 * pass collects candidates, branches are built by replaying MLS bytes against
 * retained states, and the six-step comparison picks one. The superseded
 * MIP-era rule — lowest outer `created_at`, then lowest Nostr event id — is
 * gone, and deliberately: both are transport metadata the sender chooses and
 * MLS does not authenticate, so a member could win every race by backdating.
 */
class MarmotInboundProcessor(
    private val groupManager: MlsGroupManager,
    private val keyPackageRotationManager: KeyPackageRotationManager,
    private val convergence: MarmotConvergenceEngine = MarmotConvergenceEngine(groupManager),
) {
    private val processedIdsMutex = Mutex()

    /**
     * Serializes Welcome joins (whose group ID is only recovered inside
     * `groupManager.processWelcome`) against [resetGroup] state reloads and [forgetGroup] teardowns.
     *
     * Lock order: `welcomeResetLock -> withIngestLock(groupId) -> convergence.mutex / processedIdsMutex / groupManager.mutex`.
     */
    private val welcomeResetLock = Mutex()

    /**
     * A local check of each joined state before it is installed: the post-quantum key pins, which
     * throw [com.vitorpamplona.marmot.appComponents.accountIdentityProof.PeerPqKeyUnconfirmedException]
     * to hold the Welcome. Null admits every Welcome the protocol accepts.
     */
    @Volatile
    var welcomeAdmission: ((group: MlsGroup, nostrGroupId: HexKey) -> Unit)? = null

    /**
     * Where a Welcome's referenced ratchet tree is fetched from (`features/ratchet-tree-reference.md`).
     * Null: a Welcome that names one is refused, the KeyPackage untouched.
     */
    @Volatile
    var ratchetTreeBlobs: RatchetTreeBlobs? = null

    /**
     * Marmot message ids (`SHA-256` over the recovered `MLSMessage` bytes) we
     * have already applied, newest last.
     *
     * NOT Nostr event ids. `transports/nostr.md` is explicit: the Nostr event
     * id is transport evidence and MUST NOT be the deduplication id. Relays
     * redeliver, and a client subscribed to several relays receives the same
     * group message repeatedly — those copies share MLS bytes but each carries
     * its own fresh ephemeral pubkey and therefore a different event id, so an
     * event-id dedup collapses nothing. Worse, a hostile republisher can mint
     * unlimited distinct event ids for one MLS message.
     */
    private val processedMessageIds = LinkedHashMap<String, HexKey?>()

    /** One lock per group, so one group's events are processed one at a time: see [processGroupEvent]. */
    private val ingestLocks = HashMap<HexKey, Mutex>()

    companion object {
        private const val MAX_PROCESSED_IDS = 10_000

        /**
         * Check if an unwrapped event is a Marmot WelcomeEvent.
         */
        fun isWelcomeEvent(event: Event): Boolean = event.kind == WelcomeEvent.KIND
    }

    /**
     * `message_id = SHA-256(mls_message_bytes)` — the Marmot message id from
     * `foundation/wire-envelopes.md`, computed over the recovered bytes
     * without re-encoding so two transport copies of one MLS message agree.
     *
     * For a commit these are byte-for-byte its `commit_digest`, so convergence
     * needs no second hash.
     */
    private fun marmotMessageId(mlsBytes: ByteArray): String = sha256(mlsBytes).toHexKey()

    /**
     * Process an inbound GroupEvent (kind:445).
     *
     * Flow:
     * 1. Extract group ID from `h` tag
     * 2. Get the exporter key from MlsGroupManager
     * 3. Decrypt outer ChaCha20-Poly1305 layer → raw MLS bytes
     * 4. Parse the MLS message to determine type:
     *    - PrivateMessage with APPLICATION content → MLS decrypt → return inner event
     *    - PrivateMessage/PublicMessage with COMMIT content → process commit
     *    - PrivateMessage/PublicMessage with PROPOSAL content → queue proposal
     *
     * @param groupEvent the incoming kind:445 event
     * @return the processing result
     */
    suspend fun processGroupEvent(groupEvent: GroupEvent): GroupEventResult {
        val groupId =
            groupEvent.groupId()
                ?: return GroupEventResult.Error(null, "GroupEvent missing h tag (group ID)")

        if (!groupManager.isMember(groupId)) {
            return GroupEventResult.Error(groupId, "Not a member of group $groupId")
        }

        // One event of a group at a time. Two copies of one message arriving
        // together (two relays, a live subscription beside a catch-up) would
        // otherwise both pass the dedup check before either is remembered, and
        // two commits of one group would race each other into the MLS state.
        return withIngestLock(groupId) { processGroupEventLocked(groupId, groupEvent) }
    }

    private suspend fun <T> withIngestLock(
        groupId: HexKey,
        block: suspend () -> T,
    ): T {
        val ingestLock = processedIdsMutex.withLock { ingestLocks.getOrPut(groupId) { Mutex() } }
        return ingestLock.withLock { block() }
    }

    private suspend fun processGroupEventLocked(
        groupId: HexKey,
        groupEvent: GroupEvent,
    ): GroupEventResult {
        // Lifecycle BEFORE anything is retained. A disbanded group is
        // terminal and an unrecoverable one cannot safely apply traffic, so
        // input for either is refused here rather than decrypted, retained,
        // and then quietly never acted on.
        val lifecycle = convergence.lifecycle(groupId)
        if (lifecycle == GroupLifecycleState.DISBANDED || lifecycle == GroupLifecycleState.UNRECOVERABLE) {
            return GroupEventResult.RefusedByLifecycle(groupId, lifecycle)
        }

        // Settle FIRST, so this event is processed against resolved state
        // rather than against a branch a pass is about to abandon. Inbound
        // traffic is only an opportunistic tick, though: a group that goes
        // quiet mid-pass has nothing to drive it, which is why
        // [settleDueConvergence] exists for the app layer's timer.
        convergence.settleIfDue(groupId)

        var messageId: String? = null
        val result =
            try {
                // Step 1: Outer ChaCha20-Poly1305 decryption
                val mlsBytes = tryDecryptOuterLayer(groupId, groupEvent.encryptedContent())
                if (mlsBytes == null) {
                    // Expected when this kind:445 was encrypted with an epoch
                    // key that predates our join (classical MLS forward
                    // secrecy), or when the sender's epoch has drifted. Not
                    // an error — callers should log at DEBUG.
                    GroupEventResult.UndecryptableOuterLayer(
                        groupId,
                        retainedEpochCount = groupManager.retainedExporterCount(groupId),
                    )
                } else {
                    // The Marmot message id is defined over the recovered MLS
                    // bytes, so dedup can only happen AFTER outer decryption —
                    // there is nothing to hash before that.
                    messageId = marmotMessageId(mlsBytes)
                    if (processedIdsMutex.withLock { messageId in processedMessageIds }) {
                        GroupEventResult.Duplicate(groupId)
                    } else {
                        // Step 2: Parse the MLS message
                        val mlsMessage = MlsMessage.decodeTls(TlsReader(mlsBytes))

                        when (mlsMessage.wireFormat) {
                            WireFormat.PRIVATE_MESSAGE -> processPrivateMessage(groupId, mlsBytes, mlsMessage)
                            WireFormat.PUBLIC_MESSAGE -> processPublicMessage(groupId, mlsBytes, mlsMessage)
                            else -> GroupEventResult.Error(groupId, "Unexpected wire format: ${mlsMessage.wireFormat}")
                        }
                    }
                }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                GroupEventResult.Error(groupId, "Failed to process GroupEvent: ${e.message}", e)
            }

        // Track processed events for dedup via an explicit allowlist of applied
        // or admitted outcomes, because for non-applied results "we saw this" is
        // not the same as "we are done with this".
        //
        // UndecryptableOuterLayer is typically a future-epoch arrival buffered
        // by the handler and replayed once a CommitProcessed advances our
        // epoch; marking it processed would send the retry into the Duplicate
        // early-return above and skip MLS decryption entirely.
        //
        // AppMessageOnCandidateBranch is the same shape one level up: the
        // payload decrypted on a branch that was losing AT THE TIME, and
        // convergence may still select that branch — this result is itself a
        // witness FOR it. Remembering the id would mean a message that landed
        // on the branch the group went on to adopt is dropped as a duplicate
        // and never rendered, which is precisely backwards. Re-processing is
        // safe: witnesses are a set keyed by sender account, so a resent
        // payload adds nothing to a branch's standing and is admitted as
        // ordinary rather than selection-relevant.
        //
        // A commit naming a proposal that has not arrived yet is the third: it
        // applies once the proposal is staged (MarmotReceiver gives it another
        // go then), so it must not read as a duplicate on that retry.
        //
        // RefusedByLifecycle returns before outer decryption and message-ID
        // extraction, so it is also excluded here alongside
        // GroupEventResult.Error: held retries (such as missing-proposal
        // commits or candidate-branch messages) stay retryable through
        // MarmotManager.ingest, with DoS on held retries bounded by
        // MarmotReceiver's per-group pending buffer. Note that because Error
        // covers all MLS/inner validation errors, permanent errors (such as a
        // forged inner id, author mismatch, or invalid membership_tag) are not
        // deduplicated here and will be re-evaluated if relayed again.
        val idToRemember = messageId
        val shouldRemember =
            when (result) {
                is GroupEventResult.ApplicationMessage,
                is GroupEventResult.CommitProcessed,
                is GroupEventResult.ProposalStaged,
                is GroupEventResult.CommitPending,
                is GroupEventResult.Duplicate,
                -> true

                is GroupEventResult.UndecryptableOuterLayer,
                is GroupEventResult.AppMessageOnCandidateBranch,
                is GroupEventResult.RefusedByLifecycle,
                is GroupEventResult.Error,
                -> false
            }
        if (idToRemember != null && shouldRemember) {
            processedIdsMutex.withLock {
                processedMessageIds[idToRemember] = groupId
                trimProcessedIdsLocked()
            }
        }

        return result
    }

    /**
     * Process a WelcomeEvent after NIP-59 gift wrap unwrapping.
     *
     * Called by the platform layer after unwrapping a GiftWrap → Seal → WelcomeEvent.
     *
     * Flow:
     * 1. Extract welcome bytes and KeyPackage event ID
     * 2. Find the matching KeyPackageBundle
     * 3. Call MlsGroupManager.processWelcome()
     * 4. Mark KeyPackage as consumed for rotation
     *
     * @param welcomeEvent the unwrapped kind:444 event
     * @param hintNostrGroupId optional group ID from the "h" tag; validated against MLS content
     *   if provided. If absent (sender omitted "h" tag), the ID is derived from the Welcome's
     *   NostrGroupData extension — the MLS content is always the authoritative source.
     * @return the processing result
     */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun processWelcome(
        welcomeEvent: WelcomeEvent,
        hintNostrGroupId: HexKey? = null,
    ): WelcomeResult =
        try {
            Log
                .d("MarmotDbg") {
                    "MarmotInboundProcessor.processWelcome: hint=${hintNostrGroupId?.take(8)} eventId=${welcomeEvent.id.take(8)}…"
                }

            val welcomeBytes = Base64.decode(welcomeEvent.welcomeBase64())
            val keyPackageEventId = welcomeEvent.keyPackageEventId()
            if (keyPackageEventId == null) {
                return WelcomeResult.Error("WelcomeEvent missing KeyPackage event ID tag")
            }
            Log
                .d("MarmotDbg") {
                    "MarmotInboundProcessor.processWelcome: welcomeBytes=${welcomeBytes.size}B looking up KeyPackage by ref=${keyPackageEventId.take(8)}…"
                }

            // Short-circuit if we're already a member of the group the
            // Welcome is inviting us to. Happens every time the app
            // restarts: the gift-wrapped kind:1059 is still on the relay
            // and gets redelivered, but the KeyPackage bundle it
            // referenced was already consumed + marked during the first
            // processing. Without this check the fallthrough below would
            // log a noisy "No matching KeyPackageBundle" warning for what
            // is actually a benign replay.
            if (hintNostrGroupId != null && groupManager.isMember(hintNostrGroupId)) {
                Log
                    .d("MarmotDbg") {
                        "MarmotInboundProcessor.processWelcome: already a member of group=${hintNostrGroupId.take(8)}… — treating Welcome as replay"
                    }
                return WelcomeResult.AlreadyJoined(hintNostrGroupId)
            }

            // Find the KeyPackageBundle the inviter encrypted to.
            //
            // The authority is the MLS Welcome itself: each EncryptedGroupSecrets
            // is addressed to a KeyPackageRef, and RFC 9420 says a joiner takes
            // the first one it holds private keys for — which is exactly what
            // OpenMLS does. The Welcome's "e" tag carries only the *Nostr event
            // id* of the kind:30443 event, which is a routing hint an inviter can
            // get wrong: MDK stamps the event id of the copy cached in its user
            // directory, so a peer that rotated its published KeyPackage while
            // MDK kept inviting from cache would be unjoinable if we trusted the
            // tag alone. Try the refs first, then fall back to the tag.
            val bundle =
                findBundleForWelcome(welcomeBytes) ?: keyPackageRotationManager.findBundleByEventId(keyPackageEventId)
            if (bundle == null) {
                Log
                    .w("MarmotDbg") {
                        "MarmotInboundProcessor.processWelcome: NO matching KeyPackageBundle for eventId=${keyPackageEventId.take(8)}… " +
                            "— inviter referenced a KeyPackage we don't have private keys for. " +
                            "Either the bundle was generated in a previous session and never persisted, " +
                            "or this account never published this KeyPackage."
                    }
                return WelcomeResult.Error(
                    "No matching KeyPackageBundle found for event $keyPackageEventId",
                )
            }
            Log
                .d("MarmotDbg") { "MarmotInboundProcessor.processWelcome: bundle found — invoking groupManager.processWelcome" }

            // `features/ratchet-tree-reference.md`: a delivery takes the tree from exactly one source,
            // inline in the GroupInfo or the `ratchet_tree` reference. A malformed tag rejects this
            // delivery only and leaves the KeyPackage as it was.
            val reference =
                try {
                    if (RatchetTreeReference.isPresentIn(welcomeEvent.tags)) RatchetTreeReference.fromTags(welcomeEvent.tags) else null
                } catch (e: IllegalArgumentException) {
                    return WelcomeResult.Error("malformed ratchet_tree reference: ${e.message}")
                }
            joinWith(welcomeBytes, bundle, hintNostrGroupId, reference)
        } catch (e: Exception) {
            // joinWith suspends on a tree blob's fetch: a cancellation there is not a bad Welcome.
            currentCoroutineContext().ensureActive()
            Log
                .w("MarmotDbg", "MarmotInboundProcessor.processWelcome: exception ${e.message}", e)
            WelcomeResult.Error("Failed to process Welcome: ${e.message}", e)
        }

    /**
     * Process a kind 442 post-quantum Welcome rumor (`transports/nostr.md`, receiver steps 4 to 6)
     * after the NIP-59 unwrap. The envelope names no KeyPackage, so every local `0x8014` wrap key is
     * tried; the one that opens it is bound by `hpke_info` to its KeyPackage, which must be among
     * those the Welcome's secrets name. Relays come only from GroupInfo `0x8004`.
     *
     * A malformed rumor, envelope or plaintext is an [WelcomeResult.Error] that leaves every
     * KeyPackage as it was. One no local key opens is not for this device (perhaps a sibling's) and
     * reads as "No matching KeyPackageBundle", as an unknown kind 444 KeyPackage does.
     *
     * @param recipientPubKey this account's x-only key, the `recipient_secp_pk` bound into `hpke_info`
     */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun processPqWelcome(
        rumor: Event,
        recipientPubKey: HexKey,
    ): WelcomeResult =
        try {
            pqWelcomeTarget(rumor, recipientPubKey).fold(
                onSuccess = { (bundle, payload) -> joinWith(payload.mlsWelcome, bundle, null, payload.ratchetTree) },
                onFailure = { WelcomeResult.Error(it.message ?: "kind 442 Welcome rejected") },
            )
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("MarmotDbg", "MarmotInboundProcessor.processPqWelcome: exception ${e.message}", e)
            WelcomeResult.Error("Failed to process kind 442 Welcome: ${e.message}", e)
        }

    /**
     * The local KeyPackage a kind 442 [rumor] is for and what it carries, without joining: steps 4
     * to 6 short of the join. A failure's message says why (malformed, or not for this device).
     */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun pqWelcomeTarget(
        rumor: Event,
        recipientPubKey: HexKey,
    ): Result<Pair<KeyPackageBundle, MarmotPqWelcomeV1.Payload>> {
        if (rumor.kind != MarmotPqWelcomeV1.KIND) return Result.failure(IllegalArgumentException("not a kind 442 Welcome"))
        // Step 4: a kind 442 carries no tag at all, and standard padded base64 content.
        if (rumor.tags.isNotEmpty()) return Result.failure(IllegalArgumentException("a kind 442 Welcome carries no tags"))
        val envelope =
            try {
                val bytes = Base64.Default.decode(rumor.content)
                require(Base64.Default.encode(bytes) == rumor.content) { "kind 442 content is not canonical base64" }
                MarmotPqWelcomeV1.parse(bytes)
            } catch (e: IllegalArgumentException) {
                return Result.failure(IllegalArgumentException("malformed kind 442 Welcome: ${e.message}"))
            }
        val recipient = recipientPubKey.hexToByteArray()
        // Step 5: trial decryption against every retained wrap key.
        val candidates = keyPackageRotationManager.welcomeWrapCandidates()
        try {
            for ((bundle, candidate) in candidates) {
                val plain = MarmotPqWelcomeV1.tryOpen(envelope, recipient, candidate) ?: continue
                // Step 6: from here a failure rejects the delivery and leaves the KeyPackage untouched.
                val payload =
                    try {
                        MarmotPqWelcomeV1.decodePlain(plain)
                    } catch (e: IllegalArgumentException) {
                        return Result.failure(IllegalArgumentException("malformed kind 442 Welcome payload: ${e.message}"))
                    } finally {
                        plain.fill(0)
                    }
                val welcome = decodeWelcome(payload.mlsWelcome) ?: return Result.failure(IllegalArgumentException("kind 442 mls_welcome does not decode"))
                val ref = bundle.keyPackage.reference()
                // Step 6: `mls_welcome` covers K. The single-entry rule the spec states with a
                // `ratchet_tree` reference is enforced where the reference is resolved.
                if (welcome.secrets.none { it.newMember.contentEquals(ref) }) {
                    return Result.failure(IllegalArgumentException("the kind 442 Welcome does not cover the KeyPackage its wrap key belongs to"))
                }
                return Result.success(bundle to payload)
            }
        } finally {
            candidates.forEach { it.second.wrapPrivateKey.fill(0) }
        }
        return Result.failure(IllegalStateException("No matching KeyPackageBundle: no local 0x8014 wrap key opens this kind 442 Welcome"))
    }

    private fun decodeWelcome(welcomeBytes: ByteArray): Welcome? =
        try {
            val mlsMessage = MlsMessage.decodeTls(TlsReader(welcomeBytes))
            if (mlsMessage.wireFormat == WireFormat.WELCOME) Welcome.decodeTls(TlsReader(mlsMessage.payload)) else null
        } catch (e: Exception) {
            null
        }

    /**
     * The join both Welcome kinds end in: fetch a referenced tree if there is one, process the
     * Welcome with [bundle], consume the KeyPackage, and track the group. A failure before the join
     * leaves the KeyPackage (and its wrap key) untouched.
     */
    private suspend fun joinWith(
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
        hintNostrGroupId: HexKey?,
        reference: RatchetTreeReference?,
    ): WelcomeResult {
        // `features/ratchet-tree-reference.md`: a delivery takes the tree from exactly one source,
        // inline in the GroupInfo or the `ratchet_tree` reference. A failure here rejects this
        // delivery only and leaves the KeyPackage as it was.
        val ratchetTree =
            when (val tree = referencedRatchetTree(reference, welcomeBytes, bundle)) {
                is ReferencedTree.Inline -> null
                is ReferencedTree.Fetched -> tree.bytes
                is ReferencedTree.Refused -> return WelcomeResult.Error(tree.reason)
            }

        // Join the group and seed convergence under welcomeResetLock so a concurrent
        // resetGroup reload cannot overwrite or race the newly joined state before
        // trackGroup finishes. nostrGroupId is derived from NostrGroupData inside
        // processWelcome, so the per-group lock is only known once join succeeds.
        return welcomeResetLock.withLock {
            val nostrGroupId =
                try {
                    groupManager.processWelcome(welcomeBytes, bundle, hintNostrGroupId, ratchetTree, welcomeAdmission).second
                } catch (e: PeerPqKeyUnconfirmedException) {
                    val groupId = e.alerts.firstNotNullOfOrNull { it.groupId } ?: hintNostrGroupId ?: ""
                    Log.w("MarmotInboundProcessor") { "Welcome to ${groupId.take(8)}… held: ${e.message}" }
                    return@withLock WelcomeResult.HeldForPqKeyConfirmation(groupId, e.alerts.map { it.account }.distinct(), e.alerts)
                } catch (e: MarmotAlreadyMemberException) {
                    Log.d("MarmotDbg") { "MarmotInboundProcessor.processWelcome: already a member of group=${e.nostrGroupId.take(8)}… — Welcome not applied" }
                    return@withLock WelcomeResult.AlreadyJoined(e.nostrGroupId)
                }
            Log
                .d("MarmotDbg") { "MarmotInboundProcessor.processWelcome: joined group=${nostrGroupId.take(8)}…" }

            // Mark the KeyPackage as consumed — triggers rotation. Keyed on the
            // bundle we actually used, not the "e" tag, for the same reason the
            // lookup above is.
            keyPackageRotationManager.markConsumedByRef(bundle.keyPackage.reference())

            // Seed convergence with the joined state, so the very first inbound
            // commit already has a retained parent to fall back to.
            trackGroup(nostrGroupId)

            WelcomeResult.Joined(
                nostrGroupId = nostrGroupId,
                needsKeyPackageRotation = keyPackageRotationManager.needsRotation(),
            )
        }
    }

    private sealed class ReferencedTree {
        object Inline : ReferencedTree()

        class Fetched(
            val bytes: ByteArray,
        ) : ReferencedTree()

        class Refused(
            val reason: String,
        ) : ReferencedTree()
    }

    /**
     * The out-of-band tree [welcomeEvent] names, after the checks of `features/ratchet-tree-reference.md`
     * ("Fetching and verification"): a well-formed reference, a deadline not yet passed, a Welcome whose
     * GroupInfo carries no tree and holds only this KeyPackage's secrets, then bytes of the declared size
     * and hash that decrypt under the `tree_key` a non-consuming inspection derives.
     */
    private suspend fun referencedRatchetTree(
        reference: RatchetTreeReference?,
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
    ): ReferencedTree {
        if (reference == null) return ReferencedTree.Inline
        if (TimeUtils.now().toULong() > reference.availableUntil + RatchetTreeSendPolicy.CLOCK_SKEW_SECS.toULong()) {
            return ReferencedTree.Refused("the referenced ratchet tree is past its available_until")
        }
        val inspected =
            try {
                WelcomeInspection.inspect(welcomeBytes, bundle)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                return ReferencedTree.Refused("the Welcome does not open for its ratchet tree: ${e.message}")
            }
        if (inspected.hasInlineTree) return ReferencedTree.Refused("the Welcome offers both an inline and a referenced ratchet tree")
        if (inspected.secretsCount != 1) return ReferencedTree.Refused("a Welcome with a referenced ratchet tree carries one EncryptedGroupSecrets, not ${inspected.secretsCount}")
        if (reference.blobSize > RatchetTreeSendPolicy.MAX_FETCH_BYTES) return ReferencedTree.Refused("the referenced ratchet tree is larger than this client fetches")
        val blobs = ratchetTreeBlobs ?: return ReferencedTree.Refused("this client cannot fetch a referenced ratchet tree")
        val urls = reference.usableBlossomUrls()
        if (urls.isEmpty()) return ReferencedTree.Refused("the ratchet tree reference names no locator this client follows")
        for (url in urls) {
            val blob = blobs.fetch(url, reference.blobSize) ?: continue
            // Only bytes of the declared length and hash count; anything else is this locator's failure.
            if (blob.size.toLong() != reference.blobSize || RatchetTreeBlob.hashOf(blob) != reference.blobSha256) continue
            return try {
                ReferencedTree.Fetched(RatchetTreeBlob.open(blob, inspected.treeKey))
            } catch (e: IllegalArgumentException) {
                ReferencedTree.Refused("the referenced ratchet tree is invalid: ${e.message}")
            } finally {
                inspected.treeKey.fill(0)
            }
        }
        inspected.treeKey.fill(0)
        // "Unavailable": the KeyPackage is untouched, so a later redelivery can still join.
        return ReferencedTree.Refused("the referenced ratchet tree is unavailable at every locator")
    }

    /**
     * Join a group from [welcomeBytes] with a KeyPackage [bundle] the caller already chose: a private
     * KeyPackage a sibling Welcome named, which no rotation manager holds.
     */
    suspend fun joinWithBundle(
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
    ): WelcomeResult =
        welcomeResetLock.withLock {
            try {
                val (_, nostrGroupId) = groupManager.processWelcome(welcomeBytes, bundle, null)
                trackGroup(nostrGroupId)
                WelcomeResult.Joined(nostrGroupId = nostrGroupId, needsKeyPackageRotation = false)
            } catch (e: MarmotAlreadyMemberException) {
                WelcomeResult.AlreadyJoined(e.nostrGroupId)
            } catch (e: Exception) {
                Log.w("MarmotDbg", "MarmotInboundProcessor.joinWithBundle failed", e)
                WelcomeResult.Error("Failed to process sibling Welcome: ${e.message}", e)
            }
        }

    /**
     * Resolve the KeyPackageBundle a Welcome is addressed to, the way RFC 9420
     * §12.4.3.1 (and OpenMLS) does it: walk the Welcome's EncryptedGroupSecrets
     * in order and take the first `new_member` KeyPackageRef we hold private
     * keys for.
     *
     * Returns null when the Welcome does not parse or names no KeyPackage of
     * ours — the caller then falls back to the Nostr "e" tag hint, and reports
     * the failure if that misses too.
     */
    private suspend fun findBundleForWelcome(welcomeBytes: ByteArray): KeyPackageBundle? {
        val welcome =
            try {
                val mlsMessage = MlsMessage.decodeTls(TlsReader(welcomeBytes))
                require(mlsMessage.wireFormat == WireFormat.WELCOME) { "not a Welcome wire format" }
                Welcome.decodeTls(TlsReader(mlsMessage.payload))
            } catch (e: Exception) {
                Log.d("MarmotDbg") {
                    "MarmotInboundProcessor.findBundleForWelcome: welcome did not parse (${e.message}) — falling back to the e tag"
                }
                return null
            }
        for (secret in welcome.secrets) {
            keyPackageRotationManager.findBundleByRef(secret.newMember)?.let { return it }
        }
        return null
    }

    /**
     * Mark a kind:445 event id as already processed so that a later relay
     * echo of the same event is treated as a [GroupEventResult.Duplicate]
     * instead of being re-applied.
     *
     * Records `groupId = null`, so [forgetGroup] and [resetGroup] will not clear it;
     * callers that need per-group rollback cleanup should pass the explicit `groupId`
     * via the two-argument overload.
     *
     * Callers should invoke this right after publishing a commit (e.g. from
     * [com.vitorpamplona.marmot.client.MarmotManager.addMember])
     * because `group.addMember` / `group.commit` have already advanced the
     * local epoch. Reprocessing the same commit bytes would otherwise fail
     * with a confirmation-tag / transcript mismatch.
     */
    suspend fun markMessageProcessed(marmotMessageId: HexKey) {
        markMessageProcessed(marmotMessageId, groupId = null)
    }

    /**
     * Mark a kind:445 Marmot message id as already processed, optionally associating it with
     * [groupId] so [forgetGroup] / [resetGroup] can clear per-group dedup without affecting
     * other groups.
     */
    suspend fun markMessageProcessed(
        marmotMessageId: HexKey,
        groupId: HexKey?,
    ) {
        processedIdsMutex.withLock {
            val existing = processedMessageIds[marmotMessageId]
            processedMessageIds[marmotMessageId] = groupId ?: existing
            trimProcessedIdsLocked()
        }
    }

    /** Under [processedIdsMutex]. */
    private fun trimProcessedIdsLocked() {
        val trimCount = processedMessageIds.size - MAX_PROCESSED_IDS
        if (trimCount <= 0) return
        val keys = processedMessageIds.keys.take(trimCount)
        for (key in keys) {
            processedMessageIds.remove(key)
        }
    }

    /**
     * Start tracking [groupId] for convergence.
     *
     * Call after creating, joining, or restoring a group. The engine needs the
     * current state in its retained window before the first commit arrives —
     * a commit that loses a race is only recoverable if the state it was
     * authored against is still held.
     */
    suspend fun trackGroup(groupId: HexKey) {
        withIngestLock(groupId) { convergence.trackGroup(groupId) }
    }

    /**
     * Runs [block] under [groupId]'s per-group ingest lock.
     *
     * Callers holding higher-level manager locks (e.g. `MarmotManager.commitPreparationLock`)
     * establish `managerLock -> withIngestLock(groupId)`; callbacks invoked under ingest or
     * teardown locks must never re-enter those higher-level locks.
     */
    internal suspend fun <T> withGroupIngestLock(
        groupId: HexKey,
        block: suspend () -> T,
    ): T = withIngestLock(groupId, block)

    /**
     * Record a commit WE authored and already applied locally.
     *
     * Convergence has to see our own commits or it cannot resolve a fork we are
     * half of: with no retained parent for our commit, a peer's competing one
     * would look like an unplaceable orphan and be deferred forever instead of
     * compared. [preState] must be captured BEFORE the local commit advanced
     * the group — the outbound helper cannot recover it afterwards.
     */
    suspend fun recordLocalCommit(
        groupId: HexKey,
        framedCommitBytes: ByteArray,
        sourceEpoch: Long,
        preState: MlsGroupState?,
    ) {
        withIngestLock(groupId) {
            recordLocalCommitLocked(groupId, framedCommitBytes, sourceEpoch, preState)
        }
    }

    internal suspend fun recordLocalCommitLocked(
        groupId: HexKey,
        framedCommitBytes: ByteArray,
        sourceEpoch: Long,
        preState: MlsGroupState?,
    ) {
        convergence.recordApplied(groupId, framedCommitBytes, sourceEpoch, preState)
    }

    /**
     * Offer a Commit WE authored and published that did not become canonical: peer Commits were
     * applied while its publish was in flight, so it competes with them.
     *
     * Not through [processGroupEvent]: a committer cannot process its own UpdatePath, so replayed
     * from its parent our Commit produced no state and our branch dropped out of selection here
     * while every peer could still select it. [resultingState] is the pending state it was staged
     * with, which convergence scores and, when our branch wins, installs. The Commit is also marked
     * processed, so its relay echo reads as a duplicate.
     */
    suspend fun offerOwnCommit(
        groupId: HexKey,
        framedCommitBytes: ByteArray,
        sourceEpoch: Long,
        resultingState: MlsGroupState,
    ): GroupEventResult =
        withIngestLock(groupId) {
            offerOwnCommitLocked(groupId, framedCommitBytes, sourceEpoch, resultingState)
        }

    internal suspend fun offerOwnCommitLocked(
        groupId: HexKey,
        framedCommitBytes: ByteArray,
        sourceEpoch: Long,
        resultingState: MlsGroupState,
    ): GroupEventResult {
        markMessageProcessed(marmotMessageId(framedCommitBytes), groupId)
        return when (convergence.offerOwnDivergent(groupId, framedCommitBytes, sourceEpoch, resultingState)) {
            ConvergenceAdmission.ADMITTED -> GroupEventResult.CommitPending(groupId, sourceEpoch, forkDetected = true)
            ConvergenceAdmission.DUPLICATE, ConvergenceAdmission.NOT_A_CANDIDATE -> GroupEventResult.Duplicate(groupId)
        }
    }

    /**
     * Resolve [groupId]'s open convergence pass now, without waiting for its
     * cutoff.
     *
     * The pass timers are scheduling, not semantics, so closing one early
     * changes WHEN the frozen batch is resolved and never what it resolves to.
     * Returns null when no pass is open.
     *
     * Not while an event of the group is being ingested: a Commit applied between the rewind and
     * the moment the retained window follows it would be missing from that window.
     */
    suspend fun resolveConvergence(groupId: HexKey): ConvergenceResolution? = withIngestLock(groupId) { convergence.settle(groupId) }

    /**
     * Resolve every group whose convergence pass has reached its cutoff.
     *
     * A quiet group settles nothing on its own — there is no inbound traffic to
     * carry it — so the app layer should also drive this from a timer for as
     * long as [openConvergencePasses] is non-empty.
     */
    suspend fun settleDueConvergence(): List<ConvergenceResolution> =
        convergence.openPasses().keys.mapNotNull { groupId ->
            withIngestLock(groupId) { convergence.settleIfDue(groupId) }
        }

    /** The last pass of [groupId] that settled a contest between branches, and how. */
    suspend fun lastContestedResolution(groupId: HexKey): ConvergenceResolution? = convergence.lastContestedResolution(groupId)

    /** Groups with an open convergence pass, and the base epoch each snapshotted. */
    suspend fun openConvergencePasses(): Map<HexKey, Long> = convergence.openPasses()

    /** Convergence status for [groupId]; `SETTLED` when no pass is running. */
    suspend fun convergenceStatus(groupId: HexKey): ConvergenceStatus = convergence.status(groupId)

    /** Group lifecycle state for [groupId], including a running pass's `Recovering`. */
    suspend fun groupLifecycle(groupId: HexKey): GroupLifecycleState = convergence.lifecycle(groupId)

    /** Drop all convergence state. */
    suspend fun clearPendingCommits() {
        convergence.clear()
    }

    /**
     * Drop in-memory convergence state and per-group processed-message deduplication for [groupId],
     * optionally running [removeState] atomically under both the global `welcomeResetLock` and
     * [groupId]'s ingest lock (`welcomeResetLock -> withIngestLock(groupId)`).
     *
     * Holding `welcomeResetLock` and [groupId]'s ingest lock across [removeState], convergence
     * forget, and dedup cleanup prevents a concurrent Welcome join (`processWelcome` /
     * [joinWithBundle]) from joining after [removeState] deletes MLS state and then having its
     * freshly seeded convergence state dropped by this teardown.
     *
     * Intended for group teardown (leave, reset-out-of-sync, discard, or delete); rollback callers
     * that re-seed the group should use [resetGroup] so forget, state reload, and reseed happen
     * atomically under `welcomeResetLock -> withIngestLock(groupId)`.
     *
     * Caller requirements for [removeState]:
     * - Runs while holding BOTH the processor-global non-reentrant `welcomeResetLock` AND
     *   [groupId]'s non-reentrant ingest lock. Consequently, [removeState] MUST NOT invoke
     *   `processWelcome`, [joinWithBundle], [resetGroup], or [forgetGroup] for **any** group,
     *   MUST NOT invoke [MarmotInboundProcessor] ingest or convergence methods for [groupId], and
     *   MUST NOT wait on a host lock that a coroutine entering a Welcome join or ingest can
     *   already hold.
     * - Keep [removeState] brief: `welcomeResetLock` blocks Welcome joins across all groups while
     *   it runs.
     *
     * In-memory only: does not remove persisted convergence windows from the durable state store.
     * Unrelated groups — including open convergence passes, terminal `DISBANDED` /
     * `UNRECOVERABLE` states, and their deduplication entries — are unaffected.
     */
    suspend fun forgetGroup(
        groupId: HexKey,
        removeState: suspend () -> Unit = {},
    ) {
        welcomeResetLock.withLock {
            withIngestLock(groupId) {
                removeState()
                convergence.forget(groupId)
                processedIdsMutex.withLock {
                    processedMessageIds.entries.removeAll { (_, ownerGroupId) -> ownerGroupId == groupId }
                }
            }
        }
    }

    /**
     * Atomically drop in-memory convergence state and per-group processed-message deduplication
     * for [groupId], run [reloadState], and reseed convergence tracking under both the global
     * `welcomeResetLock` and [groupId]'s ingest lock (`welcomeResetLock -> withIngestLock(groupId)`).
     *
     * Holding `welcomeResetLock` and [groupId]'s ingest lock across forget, state reload, and reseed
     * prevents a concurrent [processGroupEvent], [recordLocalCommit], confirmed publish follow-through,
     * or Welcome join (`processWelcome` / `joinWithBundle`) from racing the state reload or observing an
     * unseeded context in between.
     *
     * Caller requirements for [reloadState]:
     * - Runs while holding BOTH the processor-global non-reentrant `welcomeResetLock` (which
     *   serializes Welcome joins across all groups) AND [groupId]'s non-reentrant ingest lock.
     *   Consequently, [reloadState] MUST NOT invoke `processWelcome`, [joinWithBundle],
     *   [resetGroup], or [forgetGroup] for **any** group, MUST NOT invoke [MarmotInboundProcessor]
     *   ingest or convergence methods for [groupId], and MUST NOT wait on a host lock that a
     *   coroutine entering a Welcome join (any group) or ingest ([groupId]) can already hold.
     * - Keep [reloadState] brief: `welcomeResetLock` blocks Welcome joins across all groups while it runs.
     * - Re-seed reads from [groupManager]'s in-memory snapshot and persisted convergence window, so
     *   [reloadState] must replace the live MLS group in [groupManager] with
     *   [MlsGroupManager.reloadState] rather than only rolling back durable storage or calling
     *   [MlsGroupManager.installState] (which returns early when `groupContext` is unchanged and
     *   therefore leaves an application-message ratchet advance in place).
     * - Must not swallow rollback failures: if [reloadState] throws, convergence and dedup for
     *   [groupId] have already been cleared without reseeding.
     *
     * In-memory only: persisted convergence windows in the state store are not deleted here, so
     * the reseed reads whatever [reloadState] left in memory and in the durable window store.
     * Unrelated groups — including open convergence passes, terminal `DISBANDED` /
     * `UNRECOVERABLE` states, and their deduplication entries — are unaffected.
     */
    suspend fun resetGroup(
        groupId: HexKey,
        reloadState: suspend () -> Unit = {},
    ) {
        welcomeResetLock.withLock {
            withIngestLock(groupId) {
                convergence.forget(groupId)
                processedIdsMutex.withLock {
                    processedMessageIds.entries.removeAll { (_, ownerGroupId) -> ownerGroupId == groupId }
                }
                reloadState()
                convergence.trackGroup(groupId)
            }
        }
    }

    /**
     * Remove a single [marmotMessageId] from the in-memory deduplication cache under [groupId]'s
     * ingest lock so a rolled-back event can be replayed without dropping the rest of the group's
     * cache or racing an in-flight [processGroupEvent] for [groupId].
     *
     * Note: [groupId] selects the per-group ingest lock for serialization; removal itself is keyed
     * by [marmotMessageId].
     */
    suspend fun forgetProcessedMessage(
        groupId: HexKey,
        marmotMessageId: HexKey,
    ) {
        withIngestLock(groupId) {
            processedIdsMutex.withLock {
                processedMessageIds.remove(marmotMessageId)
            }
        }
    }

    private suspend fun processPrivateMessage(
        groupId: HexKey,
        mlsBytes: ByteArray,
        mlsMessage: MlsMessage,
    ): GroupEventResult {
        // Peek at content type from the PrivateMessage header
        val privMsg = PrivateMessage.decodeTls(TlsReader(mlsMessage.payload))

        return when (privMsg.contentType) {
            ContentType.APPLICATION -> {
                // The bytes the outer layer gave, not a re-encoding of them.
                val bytes = mlsBytes
                val attributed =
                    try {
                        groupManager.decryptAndAttribute(groupId, bytes)
                    } catch (e: Exception) {
                        currentCoroutineContext().ensureActive()
                        null
                    }
                val decrypted = attributed?.message
                if (attributed == null || decrypted == null) {
                    // Canonical state and every retained canonical epoch
                    // failed. Before giving up, try the branches convergence is
                    // holding — a payload sent on a fork decrypts on no
                    // canonical epoch by construction.
                    val onCandidate = processCandidateBranchMessage(groupId, bytes)
                    val currentEpoch = groupManager.currentEpoch(groupId)
                    if (onCandidate is GroupEventResult.Error && currentEpoch != null && privMsg.epoch < currentEpoch - MlsGroup.RETAIN_EPOCHS) {
                        // Older than mls-kmp keeps an epoch's receiver data. The outer layer
                        // still peels (exporters are kept for MDK's five-epoch lookback, so a
                        // Commit that old still reaches convergence), but the message cannot
                        // open: it is what a message from before we joined is, not a failure.
                        // From mls-kmp 1.5.1 both windows are five and this is reached only by
                        // a message the outer layer peeled from a branch no longer held.
                        GroupEventResult.UndecryptableOuterLayer(groupId, retainedEpochCount = groupManager.retainedExporterCount(groupId))
                    } else {
                        onCandidate
                    }
                } else {
                    val payload = readPayload(decrypted.content.decodeToString())
                    if (payload.forgedId) {
                        return GroupEventResult.Error(groupId, "inner event id does not match its content")
                    }
                    val author = payload.author

                    // `foundation/application-messages.md`, "Receiver
                    // authentication": the inner author MUST equal the account
                    // the MLS sender leaf authenticates. Without it any member
                    // could mint messages attributed to anyone else in the
                    // group. Payloads with no author field at all (raw bytes
                    // via buildGroupEventFromBytes) have nothing to compare.
                    // The identity is the one the leaf held in the epoch the
                    // message was sent in: a late message's leaf may hold
                    // someone else today.
                    val senderIdentity = attributed.senderIdentityHex
                    if (author != null && (senderIdentity == null || author != senderIdentity)) {
                        return GroupEventResult.Error(
                            groupId,
                            "inner event pubkey ($author) does not match MLS sender identity ($senderIdentity)",
                        )
                    }

                    // A payload that passed the checks is an app-payload
                    // witness for the canonical branch at its epoch. The
                    // incumbent is rebuilt and rescored at every resolution, so
                    // counting only divergent branches would let any fork win
                    // the witness steps unopposed.
                    if (author != null && senderIdentity != null) {
                        convergence.recordCanonicalWitness(groupId, decrypted.epoch, senderIdentity)
                    }

                    GroupEventResult.ApplicationMessage(
                        groupId = groupId,
                        innerEventJson = payload.eventJson,
                        senderLeafIndex = decrypted.senderLeafIndex,
                        epoch = decrypted.epoch,
                    )
                }
            }

            ContentType.COMMIT -> {
                handleCommitEvent(groupId, mlsBytes, mlsMessage)
            }

            ContentType.PROPOSAL -> {
                GroupEventResult.Error(groupId, "Standalone proposals not yet supported")
            }
        }
    }

    private suspend fun processPublicMessage(
        groupId: HexKey,
        mlsBytes: ByteArray,
        mlsMessage: MlsMessage,
    ): GroupEventResult {
        val pubMsg = PublicMessage.decodeTls(TlsReader(mlsMessage.payload))

        return when (pubMsg.contentType) {
            ContentType.COMMIT -> {
                handleCommitEvent(groupId, mlsBytes, mlsMessage)
            }

            ContentType.PROPOSAL -> {
                // wn/openmls publishes SelfRemove as a standalone PublicMessage
                // proposal — admins fold it into their next commit. Stage it
                // locally so a subsequent commit's `ProposalRef` can resolve;
                // without this every other member silently dropped the
                // proposal and the admin's commit then failed with "Commit
                // references unknown proposal" (marmot-interop test 15).
                if (groupManager.getGroup(groupId) == null) {
                    return GroupEventResult.Error(groupId, "Group not found")
                }
                try {
                    // Staged AND persisted: the pool is an obligation to
                    // commit, so it has to outlive this process.
                    groupManager.receiveStandaloneProposal(groupId, pubMsg)
                    GroupEventResult.ProposalStaged(groupId, pubMsg.sender.leafIndex)
                } catch (e: Exception) {
                    GroupEventResult.Error(
                        groupId,
                        "Failed to stage standalone proposal: ${e.message}",
                        e,
                    )
                }
            }

            ContentType.APPLICATION -> {
                GroupEventResult.Error(groupId, "Application messages should use PrivateMessage")
            }
        }
    }

    /**
     * A decrypted app payload, read once.
     *
     * [author] is the account the payload claims, or null when it has none.
     * [eventJson] is the Event-shaped JSON the app layer consumes. [forgedId]
     * is true for an event-shaped payload whose id is not the hash of its
     * content: such a payload must be dropped, never delivered without an
     * author, because the app layer keys deletions, edits and moderation
     * verdicts by that id.
     */
    private class AppPayload(
        val author: HexKey?,
        val eventJson: String,
        val forgedId: Boolean,
    )

    /**
     * The canonical shape is tried first, because that is what a conformant
     * peer sends and its checks are the strict ones, its id included. The
     * legacy fall-back exists only for payloads this client itself wrote
     * before the switch to the unsigned shape: those carry a `sig` member,
     * which the strict decoder refuses by design. Their id was computed by a
     * signer, so it is checked here too; without that, a member could reuse
     * another event's id (an admin's authorized deletion) and inherit its
     * verdict. A payload that is neither shape has no author.
     *
     * The application pipeline is built around `Event`, which requires a `sig`
     * member; the wire form must not carry one. Rather than force every
     * consumer to learn a second shape, the empty signature is re-added here at
     * the boundary. The id is unaffected either way — NIP-01 never hashed the
     * signature — so a message keeps one identity across the conversion.
     */
    private fun readPayload(payload: String): AppPayload {
        MarmotAppEvent.decodeOrNull(payload)?.let { appEvent ->
            return AppPayload(appEvent.pubKey, appEvent.toJson().dropLast(1) + ",\"sig\":\"\"}", forgedId = false)
        }
        val legacy = Event.fromJsonOrNull(payload) ?: return AppPayload(null, payload, forgedId = false)
        return AppPayload(legacy.pubKey, payload, forgedId = !legacy.verifyId())
    }

    /**
     * Try an app message against the retained candidate branches.
     *
     * A payload that decrypts here is NOT delivered: it belongs to a branch
     * that is not canonical, and handing it to the application would render a
     * message the canonical state contradicts. What it can do is witness for
     * that branch — but only if it passes the SAME payload checks a delivered
     * one does. Decryption alone is not a witness; without the author check a
     * single member could forge many distinct sender identities and buy a
     * branch the witness quorum outright.
     */
    private suspend fun processCandidateBranchMessage(
        groupId: HexKey,
        mlsBytes: ByteArray,
    ): GroupEventResult {
        val candidate =
            convergence.tryCandidateDecrypt(groupId, mlsBytes)
                ?: return GroupEventResult.Error(
                    groupId,
                    "Application message decrypts on no canonical epoch or retained candidate branch",
                )

        val payload = readPayload(candidate.content.decodeToString())
        val author = payload.author
        val sender = candidate.senderAccount
        val valid = !payload.forgedId && author != null && sender != null && author == sender
        if (valid) {
            convergence.recordWitness(groupId, candidate.stateId, sender)
        }
        return GroupEventResult.AppMessageOnCandidateBranch(
            groupId = groupId,
            branchStateId = candidate.stateId,
            epoch = candidate.epoch,
            countedAsWitness = valid,
        )
    }

    /**
     * Apply an inbound commit, letting convergence decide anything ambiguous.
     *
     * Commits that extend the current tip apply straight away rather than being
     * held for a pass. That is not a shortcut past convergence: the state the
     * commit was applied to is retained, so a competitor authored against the
     * same parent is still recoverable afterwards — it simply stops
     * authenticating against the new tip, which is precisely how the fork is
     * detected. Holding every commit for the quiescence window instead would
     * tax the overwhelmingly common single-commit case with a second of
     * latency and change no outcome.
     */
    private suspend fun handleCommitEvent(
        groupId: HexKey,
        mlsBytes: ByteArray,
        mlsMessage: MlsMessage,
    ): GroupEventResult {
        if (groupManager.getGroup(groupId) == null) {
            return GroupEventResult.Error(groupId, "Group not found")
        }
        return applyCommit(groupId, mlsBytes, mlsMessage)
    }

    /** Applies the commit [mlsBytes] the outer layer of an inbound kind:445 gave, already decoded as [mlsMessage]. */
    private suspend fun applyCommit(
        groupId: HexKey,
        mlsBytes: ByteArray,
        mlsMessage: MlsMessage,
    ): GroupEventResult =
        try {
            when (mlsMessage.wireFormat) {
                WireFormat.PRIVATE_MESSAGE -> {
                    // Sniff the PrivateMessage epoch without consuming any
                    // ratchet state. Past-epoch echoes and future-epoch
                    // arrivals must not advance the secret tree — otherwise
                    // the real handshake / application message gets rejected
                    // when it finally arrives.
                    val privPeek = PrivateMessage.decodeTls(TlsReader(mlsMessage.payload))
                    val currentEpoch = groupManager.currentEpoch(groupId)
                    when {
                        currentEpoch != null && privPeek.epoch < currentEpoch -> {
                            GroupEventResult.Duplicate(groupId)
                        }

                        currentEpoch != null && privPeek.epoch > currentEpoch -> {
                            GroupEventResult.Error(
                                groupId,
                                "PrivateMessage epoch ${privPeek.epoch} is ahead of local epoch $currentEpoch; ignoring",
                            )
                        }

                        else -> {
                            // Read before the Commit merges: the pool is empty after.
                            val leavers = groupManager.snapshot(groupId)?.let(::selfRemoveSenders).orEmpty()
                            val decrypted = groupManager.decrypt(groupId, mlsBytes)
                            if (decrypted.contentType == ContentType.COMMIT) {
                                GroupEventResult.CommitProcessed(groupId, groupManager.currentEpoch(groupId) ?: 0, leavers)
                            } else {
                                GroupEventResult.Error(
                                    groupId,
                                    "Expected COMMIT but got ${decrypted.contentType}",
                                )
                            }
                        }
                    }
                }

                WireFormat.PUBLIC_MESSAGE -> {
                    val pubMsg = PublicMessage.decodeTls(TlsReader(mlsMessage.payload))
                    val tag = pubMsg.confirmationTag
                    val currentEpoch = groupManager.currentEpoch(groupId)
                    when {
                        tag == null -> {
                            GroupEventResult.Error(groupId, "PublicMessage commit missing confirmation_tag")
                        }

                        // A commit for an epoch we already left is either an
                        // echo of something applied, or the losing half of a
                        // same-epoch race. Convergence tells them apart by
                        // asking whether any RETAINED state authenticates it:
                        // an echo authenticates nothing (we consumed its
                        // parent), a competitor authenticates the parent we
                        // still hold.
                        //
                        // Either way it must not go to `processCommit`, which
                        // partially mutates tree / groupContext / epochSecrets
                        // before throwing on the confirmation-tag check and
                        // leaves local state diverged from every other
                        // member's. The fork is replayed against a CLONE of
                        // the retained state instead, so the live group is
                        // never touched until selection has decided.
                        currentEpoch != null && pubMsg.epoch < currentEpoch -> {
                            when (convergence.offerDivergent(groupId, mlsBytes, pubMsg.epoch)) {
                                ConvergenceAdmission.ADMITTED -> {
                                    GroupEventResult.CommitPending(groupId, pubMsg.epoch, forkDetected = true)
                                }

                                ConvergenceAdmission.DUPLICATE,
                                ConvergenceAdmission.NOT_A_CANDIDATE,
                                -> {
                                    GroupEventResult.Duplicate(groupId)
                                }
                            }
                        }

                        // Ahead of us, it may still extend a competing branch
                        // convergence holds: try that before refusing it.
                        currentEpoch != null && pubMsg.epoch > currentEpoch -> {
                            offerToCandidateBranch(groupId, mlsBytes, pubMsg.epoch)
                                ?: GroupEventResult.Error(
                                    groupId,
                                    "Commit epoch ${pubMsg.epoch} is ahead of local epoch $currentEpoch; ignoring",
                                )
                        }

                        else -> {
                            // RFC 9420 §6.2 — reject PublicMessage commits
                            // whose membership_tag doesn't match what the
                            // current epoch's membership_key would produce.
                            // Without this an outsider with the outer
                            // exporter secret could inject arbitrary commit
                            // bytes and advance the group past them.
                            val group = groupManager.getGroup(groupId)
                            if (group != null && !group.verifyPublicMessageCommitMembershipTag(pubMsg)) {
                                // Our epoch number, another branch: the next
                                // Commit of a fork convergence is resolving.
                                offerToCandidateBranch(groupId, mlsBytes, pubMsg.epoch)
                                    ?: GroupEventResult.Error(
                                        groupId,
                                        "Invalid membership_tag on PublicMessage commit",
                                    )
                            } else {
                                // Captured BEFORE the epoch advance: this is
                                // the parent a competing commit authenticates
                                // against, and without it a commit that lost
                                // the race would have nothing to replay on and
                                // could never be reconsidered.
                                val preState = groupManager.snapshot(groupId)
                                groupManager.processCommit(
                                    nostrGroupId = groupId,
                                    commitBytes = pubMsg.content,
                                    senderLeafIndex = pubMsg.sender.leafIndex,
                                    confirmationTag = tag,
                                    signature = pubMsg.signature,
                                )
                                convergence.recordApplied(groupId, mlsBytes, pubMsg.epoch, preState)
                                GroupEventResult.CommitProcessed(
                                    groupId,
                                    groupManager.currentEpoch(groupId) ?: 0,
                                    preState?.let(::selfRemoveSenders).orEmpty(),
                                )
                            }
                        }
                    }
                }

                else -> {
                    GroupEventResult.Error(groupId, "Unexpected wire format for commit")
                }
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            if (MarmotMissingProposalException.isMissingProposal(e)) {
                GroupEventResult.Error(groupId, "Commit references a proposal not received yet", MarmotMissingProposalException(groupId, e))
            } else {
                GroupEventResult.Error(groupId, "Failed to apply commit: ${e.message}", e)
            }
        }

    /**
     * A Commit that does not extend the canonical tip but may extend a competing
     * branch convergence holds (its parent is a state another divergent Commit
     * produced). Null when convergence has no such parent for it.
     */
    private suspend fun offerToCandidateBranch(
        groupId: HexKey,
        mlsBytes: ByteArray,
        sourceEpoch: Long,
    ): GroupEventResult? =
        when (convergence.offerDivergent(groupId, mlsBytes, sourceEpoch)) {
            ConvergenceAdmission.ADMITTED -> GroupEventResult.CommitPending(groupId, sourceEpoch, forkDetected = true)
            ConvergenceAdmission.DUPLICATE -> GroupEventResult.Duplicate(groupId)
            ConvergenceAdmission.NOT_A_CANDIDATE -> null
        }

    /**
     * Decrypt the outer ChaCha20-Poly1305 layer, trying the current epoch's
     * exporter key first and falling back to retained epoch exporter keys.
     *
     * After a commit advances the epoch, late-arriving messages encrypted
     * with the previous epoch's exporter key would fail without this fallback.
     *
     * Returns null when neither the current epoch key nor any retained key
     * decrypts. This happens normally for commits/application messages from
     * epochs that predate our join (we never held those keys), so callers
     * should treat null as an expected "nothing to do here" outcome and log
     * at DEBUG, not as an error.
     */
    private suspend fun tryDecryptOuterLayer(
        groupId: HexKey,
        encryptedContent: String,
    ): ByteArray? {
        // The current epoch's key first, then the retained epochs', most recent
        // first: derived once per epoch by the manager, not per event, since
        // anyone who reads the public h tag can make us try them all.
        for (key in groupManager.groupEventKeys(groupId)) {
            try {
                return GroupEventEncryption.decrypt(encryptedContent, key)
            } catch (_: Exception) {
                // Not this epoch — try the next one.
            }
        }

        // Finally the branches convergence retains. An event published on a
        // fork is keyed by that branch's epoch exporter, which appears in
        // neither the canonical nor the retained-canonical set — so without
        // this a payload on a candidate branch could never even be peeled, and
        // the branch could never accumulate witnesses.
        for (candidateKey in convergence.candidateExporterSecrets(groupId)) {
            try {
                return GroupEventEncryption.decrypt(encryptedContent, candidateKey)
            } catch (_: Exception) {
                // Not this branch — try the next.
            }
        }

        return null
    }
}

/**
 * A commit names a proposal (by reference) this device has not staged yet: the standalone proposal
 * is still on its way. It applies once that proposal arrives, so the commit is not remembered as
 * processed; [com.vitorpamplona.marmot.client.MarmotReceiver] holds it and tries again after the
 * group stages a proposal.
 */
class MarmotMissingProposalException(
    val groupId: HexKey,
    cause: Throwable,
) : IllegalStateException("Commit in $groupId references a proposal not received yet", cause) {
    companion object {
        /** Whether mls-kmp refused a commit because a proposal it names by reference is not staged. */
        fun isMissingProposal(e: Throwable): Boolean = e.message?.contains("references unknown proposal") == true
    }
}
