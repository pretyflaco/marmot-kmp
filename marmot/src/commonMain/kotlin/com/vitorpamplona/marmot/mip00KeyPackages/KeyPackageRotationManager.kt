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
package com.vitorpamplona.marmot.mip00KeyPackages

import com.vitorpamplona.crypto.curve25519.Ed25519
import com.vitorpamplona.crypto.curve25519.X25519
import com.vitorpamplona.crypto.mldsa.MlDsaKeyPair
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV2
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageRotationManager.Companion.SNAPSHOT_VERSION
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCryptoProvider
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.mls.tree.LeafNodeSource
import com.vitorpamplona.mls.tree.Lifetime
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * Manages KeyPackage creation and rotation lifecycle (MIP-00).
 *
 * Key responsibilities:
 * - Generate fresh KeyPackages for publishing
 * - Track consumed KeyPackages that need rotation after Welcome processing
 * - Provide bundles for group joins
 * - Handle periodic rotation for long-lived KeyPackages
 *
 * After a KeyPackage is consumed by a Welcome message:
 * 1. A new KeyPackage MUST be published to the same d-tag slot
 * 2. Whether the old bundle may be discarded depends on the LastResort marker:
 *    a plain KeyPackage is single-use and its private keys are dropped, while a
 *    KeyPackage carrying `0x000A` is reusable by contract and its bundle is
 *    kept (bounded) in [retainedBundles] so a later Welcome addressed to the
 *    same KeyPackage still joins.
 *
 * Per MIP-00 spec, each user should maintain up to [KeyPackageUtils.MAX_SLOTS]
 * KeyPackage slots, rotating consumed ones promptly.
 */
class KeyPackageRotationManager(
    private val store: KeyPackageBundleStore? = null,
    /** The component ids the KeyPackages this manager mints advertise. */
    private val supportedComponents: List<Int> = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
) {
    /** The 2.x constructor, kept so code compiled against it still links. */
    @Deprecated("Use the constructor with supportedComponents. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    constructor(store: KeyPackageBundleStore? = null) : this(store, CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)

    /**
     * Extra leaf dictionary entries for each KeyPackage this manager mints, from its leaf signature
     * key: in device-group mode, this device's `0x800f` tag (`device-tag-v1.md` "Producing tags").
     */
    @Volatile
    var leafComponents: ((signatureKey: ByteArray) -> List<ComponentData>)? = null

    /**
     * Whether the KeyPackages this manager publishes list the `0xf2e1` ratchet-tree-reference marker
     * (`features/ratchet-tree-reference.md`, "Capability"): on only while the client can fetch a
     * referenced tree, which [com.vitorpamplona.marmot.client.MarmotManager.ratchetTreeBlobs] sets.
     */
    @Volatile
    var advertiseRatchetTreeReference: Boolean = false

    /**
     * The ciphersuite ids this device runs, `0x0001` always among them
     * (`foundation/key-packages.md`, "Devices and publication slots"). Every KeyPackage it mints lists
     * all of them in `capabilities.ciphersuites`; each one other than `0x0001` gets its own KeyPackage
     * in the derived secondary slot of [KeyPackageSlots.deriveSuiteSlot]. Set by
     * [com.vitorpamplona.marmot.client.MarmotManager.supportedCiphersuites].
     */
    @Volatile
    var supportedCiphersuites: List<Int> = listOf(MlsCiphersuite.DEFAULT.id)

    /**
     * The account's ML-DSA-44 keypair for the `0x8011` proof each minted KeyPackage carries
     * (`account-identity-proof-v3.md`), or null to mint without one. It throws when the seed store
     * cannot answer, and then no KeyPackage is minted: fail closed, never a silent v2-only one.
     * [com.vitorpamplona.marmot.client.MarmotManager.pqIdentity] sets it.
     */
    @Volatile
    var pqKeyPair: (suspend () -> MlDsaKeyPair)? = null

    private val mutex = Mutex()
    private val activeBundles = mutableMapOf<String, KeyPackageBundle>()
    private val pendingRotations = mutableSetOf<String>()

    /**
     * Maps logical slot names (e.g., "primary") to their persisted random d-tag values.
     * Per MIP-00, each slot gets a cryptographically random 64-char hex d-tag on first
     * use, which is then reused for all rotations of that slot.
     */
    private val namedSlotDTags = mutableMapOf<String, String>()

    /**
     * Maps the Nostr event id (kind:30443) of a published KeyPackage to the
     * d-tag slot whose bundle backs it. The welcome event references its
     * consumed KeyPackage by Nostr event id (the MIP-02 "e" tag), but
     * [activeBundles] is keyed by d-tag slot — so we need this side index
     * to recover the matching bundle on the receive side.
     *
     * Populated by [recordPublishedEventId], which is called right after
     * the kind:30443 event is signed (the event id is only known then).
     * Also persisted in the snapshot so it survives app restart.
     */
    private val eventIdToSlot = mutableMapOf<String, String>()

    /**
     * Published KeyPackages we deliberately keep the private keys for, keyed by
     * the Nostr event id (kind:30443) they were published as.
     *
     * Two things land here. A KeyPackage a Welcome consumed, per the
     * last-resort reasoning below; and a KeyPackage a slot regenerated out from
     * under, which is retained for a plainer reason: regenerating replaces
     * `activeBundles[slot]` but does nothing to the kind:30443 already sitting
     * on relays, so dropping its keys would leave us advertising a KeyPackage
     * no one can invite us through. Keeping it is what makes the advertisement
     * honest.
     *
     * A KeyPackage carrying the LastResort marker (`0x000A`) is not single-use:
     * OpenMLS skips `delete_key_package` for one, so MDK — which marks every
     * KeyPackage last-resort and caches the peer KeyPackage it resolved — will
     * happily address a second, third and fourth Welcome to the same
     * KeyPackage of ours. Dropping the bundle after the first Welcome made all
     * of those unjoinable.
     *
     * Retention is bounded on both axes: at most [MAX_RETAINED_BUNDLES] entries
     * (oldest evicted first), and never past the KeyPackage's own `not_after`
     * lifetime. That is the whole forward-secrecy cost of the last-resort
     * marker, and it is the cost we already accepted by publishing it.
     */
    private val retainedBundles = mutableMapOf<String, KeyPackageBundle>()

    /**
     * The `0x8014` private wrap keys (`nostr-welcome-wrap-key-v1.md`), keyed by the lowercase hex
     * KeyPackageRef of the KeyPackage each one belongs to. A wrap key lives exactly as long as its
     * bundle: "the exact retention and deletion bounds defined for `KeyPackage.init_key`". Every
     * persist drops the keys of bundles that are gone, so the deletion reaches the store.
     */
    private val wrapKeys = mutableMapOf<String, ByteArray>()

    /**
     * Why each [retainedBundles] entry is still held, keyed the same way.
     *
     * `foundation/key-packages.md` bounds how long a CONSUMED last-resort
     * KeyPackage keeps its `init_key`: until 24 hours after a replacement is
     * confirmed published, or `not_after` if that comes first. The grace exists
     * because an inviter may have fetched the old publication just before the
     * replacement reached it. A retained entry nobody has consumed is bounded
     * only by `not_after`, the same as MDK.
     */
    private class RetainedInfo(
        /** The d-tag slot it was published under; empty when that is unknown. */
        val slot: String,
        /** A Welcome has been processed against it. */
        var consumed: Boolean,
        /** When a replacement in [slot] was confirmed published, Unix seconds. */
        var replacedAt: Long?,
    )

    private val retainedInfo = mutableMapOf<String, RetainedInfo>()

    /**
     * Restore previously persisted bundles + rotation state from [store].
     * Call once at startup before any other use of this manager.
     * Safe to call when no store is configured (no-op in that case).
     *
     * NOTE: v1 snapshots are deliberately NOT loaded. v1 predates the
     * `eventIdToSlot` index, so any bundles it holds would be unreachable
     * to the Welcome path (which looks up bundles by Nostr event id). The
     * cleanest upgrade is to discard the v1 state, let
     * `Account.ensureMarmotKeyPackagePublished` regenerate + republish
     * fresh KeyPackages, and rely on d-tag replacement on relays to
     * replace the stale kind:30443 events.
     */
    suspend fun restoreFromStore() {
        val store = store ?: return
        val bytes =
            try {
                store.load()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w("KeyPackageRotationManager", "Failed to load persisted KeyPackages", e)
                null
            } ?: return
        try {
            val decoded = decodeSnapshot(bytes)
            if (decoded == null) {
                Log.w("KeyPackageRotationManager") {
                    "Discarding legacy v1 KeyPackage snapshot — bundles will be regenerated and republished"
                }
                // Drop any state the caller may have set and force
                // `ensureMarmotKeyPackagePublished` to publish fresh ones.
                try {
                    store.delete()
                } catch (e: Exception) {
                    Log.w("KeyPackageRotationManager", "Failed to delete legacy snapshot", e)
                }
                return
            }

            // Active bundles are reachable only through the eventId→slot
            // index, so a snapshot that has bundles but no index (upgrade
            // corner case, a corrupted save, or a rotation that never got as
            // far as publishing) can't serve a Welcome. Drop just those
            // bundles so `hasActiveKeyPackages()` is false and a fresh publish
            // happens. Everything else in the snapshot stays: the retained
            // last-resort bundles are keyed by event id directly and are still
            // the only way to join an invite sent from a peer's cache, and the
            // named slot d-tags have to stay stable or the republish lands in
            // a new addressable slot and orphans the old one.
            val unreachableActiveBundles = decoded.bundles.isNotEmpty() && decoded.eventIdToSlot.isEmpty()
            if (unreachableActiveBundles) {
                Log.w("KeyPackageRotationManager") {
                    "Restored ${decoded.bundles.size} bundle(s) but no eventId→slot mapping — dropping them, will republish"
                }
            }

            mutex.withLock {
                activeBundles.clear()
                if (!unreachableActiveBundles) activeBundles.putAll(decoded.bundles)
                pendingRotations.clear()
                pendingRotations.addAll(decoded.pending)
                eventIdToSlot.clear()
                eventIdToSlot.putAll(decoded.eventIdToSlot)
                namedSlotDTags.clear()
                namedSlotDTags.putAll(decoded.namedSlotDTags)
                retainedBundles.clear()
                retainedBundles.putAll(decoded.retainedBundles)
                retainedInfo.clear()
                // A snapshot written before the grace period was tracked says
                // nothing about why an entry is held: a consumed last-resort
                // bundle, or a displaced one never used, whose KeyPackage peers
                // may still hold and build a Welcome from. Keep the rule those
                // entries were written under, `not_after`, rather than delete a
                // key a pending invite needs a day after the upgrade.
                for (eventId in decoded.retainedBundles.keys) {
                    retainedInfo[eventId] = decoded.retainedInfo[eventId] ?: RetainedInfo(slot = "", consumed = false, replacedAt = null)
                }
                val missingInfo = decoded.retainedBundles.keys.any { it !in decoded.retainedInfo }
                wrapKeys.values.forEach { it.fill(0) }
                wrapKeys.clear()
                wrapKeys.putAll(decoded.wrapKeys)
                val pruned = pruneExpiredRetainedUnlocked()
                val orphans = dropOrphanWrapKeysUnlocked()
                if (unreachableActiveBundles || missingInfo || pruned || orphans) persistUnlocked()
            }
            Log.d("KeyPackageRotationManager") {
                "Restored ${decoded.bundles.size} active KeyPackage bundle(s), " +
                    "${decoded.pending.size} pending rotation, ${decoded.eventIdToSlot.size} eventId mapping(s), " +
                    "${decoded.namedSlotDTags.size} named slot d-tag(s), " +
                    "${decoded.retainedBundles.size} retained last-resort bundle(s)"
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("KeyPackageRotationManager", "Failed to decode persisted KeyPackages", e)
        }
    }

    /**
     * Wipe all in-memory KeyPackage bundles plus the persisted snapshot.
     * Intended for user-initiated Marmot resets — the caller is responsible
     * for re-publishing KeyPackages afterwards (e.g. via
     * `Account.ensureMarmotKeyPackagePublished`).
     */
    suspend fun clearAllState() =
        mutex.withLock {
            activeBundles.clear()
            pendingRotations.clear()
            eventIdToSlot.clear()
            namedSlotDTags.clear()
            retainedBundles.clear()
            retainedInfo.clear()
            wrapKeys.values.forEach { it.fill(0) }
            wrapKeys.clear()
            val store = store ?: return@withLock
            try {
                store.delete()
            } catch (e: Exception) {
                Log.w("KeyPackageRotationManager", "clearAllState(): failed to delete snapshot", e)
            }
        }

    private data class Snapshot(
        val bundles: Map<String, KeyPackageBundle>,
        val pending: Set<String>,
        val eventIdToSlot: Map<String, String>,
        val namedSlotDTags: Map<String, String>,
        val retainedBundles: Map<String, KeyPackageBundle>,
        val retainedInfo: Map<String, RetainedInfo>,
        val wrapKeys: Map<String, ByteArray> = emptyMap(),
    )

    /**
     * Encode the current rotation manager state to opaque bytes for
     * persistence. Caller must hold the mutex.
     */
    private fun snapshotBytesUnlocked(): ByteArray {
        val writer = TlsWriter()
        // version
        writer.putUint16(SNAPSHOT_VERSION)
        // active bundles
        writer.putUint32(activeBundles.size.toLong())
        for ((slot, bundle) in activeBundles) {
            writer.putOpaque2(slot.encodeToByteArray())
            writer.putOpaque4(bundle.keyPackage.toTlsBytes())
            writer.putOpaque2(bundle.initPrivateKey)
            writer.putOpaque2(bundle.encryptionPrivateKey)
            writer.putOpaque2(bundle.signaturePrivateKey)
        }
        // pending rotations
        writer.putUint32(pendingRotations.size.toLong())
        for (slot in pendingRotations) {
            writer.putOpaque2(slot.encodeToByteArray())
        }
        // eventId → slot (added in v2)
        writer.putUint32(eventIdToSlot.size.toLong())
        for ((eventId, slot) in eventIdToSlot) {
            writer.putOpaque2(eventId.encodeToByteArray())
            writer.putOpaque2(slot.encodeToByteArray())
        }
        // named slot → actual random d-tag (added in v3)
        writer.putUint32(namedSlotDTags.size.toLong())
        for ((name, dTag) in namedSlotDTags) {
            writer.putOpaque2(name.encodeToByteArray())
            writer.putOpaque2(dTag.encodeToByteArray())
        }
        // consumed-but-reusable last-resort bundles, by event id (added in v5)
        writer.putUint32(retainedBundles.size.toLong())
        for ((eventId, bundle) in retainedBundles) {
            writer.putOpaque2(eventId.encodeToByteArray())
            writer.putOpaque4(bundle.keyPackage.toTlsBytes())
            writer.putOpaque2(bundle.initPrivateKey)
            writer.putOpaque2(bundle.encryptionPrivateKey)
            writer.putOpaque2(bundle.signaturePrivateKey)
        }
        // why each retained bundle is held (trailing, so v5 readers skip it)
        writer.putUint32(retainedInfo.size.toLong())
        for ((eventId, info) in retainedInfo) {
            writer.putOpaque2(eventId.encodeToByteArray())
            writer.putOpaque2(info.slot.encodeToByteArray())
            writer.putUint8(if (info.consumed) 1 else 0)
            writer.putUint64(info.replacedAt ?: 0L)
        }
        // 0x8014 wrap keys by KeyPackageRef (trailing, so earlier v5 readers skip it)
        dropOrphanWrapKeysUnlocked()
        writer.putUint32(wrapKeys.size.toLong())
        for ((ref, key) in wrapKeys) {
            writer.putOpaque2(ref.encodeToByteArray())
            writer.putOpaque2(key)
        }
        return writer.toByteArray()
    }

    /**
     * Decode the persisted snapshot. Returns null if the on-disk version
     * is older than the current [SNAPSHOT_VERSION] and should be discarded
     * by the caller (see [restoreFromStore] for the rationale).
     */
    private fun decodeSnapshot(bytes: ByteArray): Snapshot? {
        val reader = TlsReader(bytes)
        val version = reader.readUint16()
        if (version != SNAPSHOT_VERSION) {
            // Older / unknown snapshot version — tell the caller to
            // discard it rather than loading partial state.
            return null
        }
        val numBundles = reader.readUint32().toInt()
        val bundles = mutableMapOf<String, KeyPackageBundle>()
        repeat(numBundles) {
            val slot = reader.readOpaque2().decodeToString()
            val kpBytes = reader.readOpaque4()
            val keyPackage = MlsKeyPackage.decodeTls(TlsReader(kpBytes))
            val initPriv = reader.readOpaque2()
            val encPriv = reader.readOpaque2()
            val sigPriv = reader.readOpaque2()
            bundles[slot] = KeyPackageBundle(keyPackage, initPriv, encPriv, sigPriv)
        }
        val numPending = reader.readUint32().toInt()
        val pending = mutableSetOf<String>()
        repeat(numPending) {
            pending.add(reader.readOpaque2().decodeToString())
        }
        val eventIdMap = mutableMapOf<String, String>()
        val numEventIds = reader.readUint32().toInt()
        repeat(numEventIds) {
            val eventId = reader.readOpaque2().decodeToString()
            val slot = reader.readOpaque2().decodeToString()
            eventIdMap[eventId] = slot
        }
        val namedSlots = mutableMapOf<String, String>()
        if (reader.hasRemaining) {
            val numNamed = reader.readUint32().toInt()
            repeat(numNamed) {
                val name = reader.readOpaque2().decodeToString()
                val dTag = reader.readOpaque2().decodeToString()
                namedSlots[name] = dTag
            }
        }
        val retained = mutableMapOf<String, KeyPackageBundle>()
        if (reader.hasRemaining) {
            val numRetained = reader.readUint32().toInt()
            repeat(numRetained) {
                val eventId = reader.readOpaque2().decodeToString()
                val keyPackage = MlsKeyPackage.decodeTls(TlsReader(reader.readOpaque4()))
                val initPriv = reader.readOpaque2()
                val encPriv = reader.readOpaque2()
                val sigPriv = reader.readOpaque2()
                retained[eventId] = KeyPackageBundle(keyPackage, initPriv, encPriv, sigPriv)
            }
        }
        val info = mutableMapOf<String, RetainedInfo>()
        if (reader.hasRemaining) {
            val numInfo = reader.readUint32().toInt()
            repeat(numInfo) {
                val eventId = reader.readOpaque2().decodeToString()
                val slot = reader.readOpaque2().decodeToString()
                val consumed = reader.readUint8() != 0
                val replacedAt = reader.readUint64().takeIf { it != 0L }
                info[eventId] = RetainedInfo(slot, consumed, replacedAt)
            }
        }
        val wraps = mutableMapOf<String, ByteArray>()
        if (reader.hasRemaining) {
            val numWraps = reader.readUint32().toInt()
            repeat(numWraps) {
                val ref = reader.readOpaque2().decodeToString()
                wraps[ref] = reader.readOpaque2()
            }
        }
        return Snapshot(bundles, pending, eventIdMap, namedSlots, retained, info, wraps)
    }

    /**
     * Persist the current state to [store]. Caller must hold the mutex.
     * Best-effort: persistence failures are logged but don't propagate, so
     * a failing disk write never breaks an in-flight Welcome / addMember.
     */
    private suspend fun persistUnlocked() {
        val store = store ?: return
        try {
            store.save(snapshotBytesUnlocked())
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("KeyPackageRotationManager", "Failed to persist KeyPackages", e)
        }
    }

    /**
     * Returns the actual d-tag (64-char random hex) for a logical slot name, generating
     * and persisting a fresh random value on first call for that name.
     *
     * Per MIP-00: "Clients SHOULD generate a cryptographically random 32-byte hex string
     * as the d tag value when first publishing a KeyPackage."
     */
    suspend fun getOrCreateSlotDTag(logicalSlotName: String): String =
        mutex.withLock {
            namedSlotDTags[logicalSlotName] ?: KeyPackageUtils.generateRandomDTag().also {
                // In the map before the snapshot is written: persisting from inside getOrPut's
                // default saved the map without it, and a restart gave the device another slot.
                namedSlotDTags[logicalSlotName] = it
                persistUnlocked()
            }
        }

    /**
     * Generate a new KeyPackage and its associated private bundle.
     *
     * @param identity the user's identity bytes (typically 32-byte Nostr pubkey)
     * @param dTagSlot the actual d-tag value (64-char hex) for addressable replacement
     * @return a [KeyPackageBundle] containing the KeyPackage and all private keys
     */
    suspend fun generateKeyPackage(
        identity: ByteArray,
        dTagSlot: String = KeyPackageUtils.PRIMARY_SLOT,
    ): KeyPackageBundle {
        val initKp = X25519.generateKeyPair()
        val encKp = X25519.generateKeyPair()
        val sigKp = Ed25519.generateKeyPair()

        val leafNode =
            buildKeyPackageLeafNode(
                encryptionKey = encKp.publicKey,
                signatureKey = sigKp.publicKey,
                identity = identity,
                signingKey = sigKp.privateKey,
            )

        val unsigned =
            MlsKeyPackage(
                initKey = initKp.publicKey,
                leafNode = leafNode,
                // LastResort (0x000A) marks this as a last-resort KeyPackage per MLS Extensions draft.
                // MDK always marks KeyPackages as last-resort via .mark_as_last_resort().
                extensions = listOf(Extension(extensionType = 0x000A, extensionData = ByteArray(0))),
                signature = ByteArray(0),
            )
        val keyPackage =
            unsigned.copy(
                signature =
                    MlsCryptoProvider.signWithLabel(
                        sigKp.privateKey,
                        "KeyPackageTBS",
                        unsigned.encodeTbs(),
                    ),
            )

        val bundle = KeyPackageBundle(keyPackage, initKp.privateKey, encKp.privateKey, sigKp.privateKey)
        mutex.withLock {
            installIntoSlotUnlocked(dTagSlot, bundle)
            persistUnlocked()
        }
        return bundle
    }

    /**
     * Generate a CURRENT-PROFILE KeyPackage and install it in [dTagSlot].
     *
     * The difference from [generateKeyPackage] is the account identity proof
     * (`0x8009`) bound into the leaf, and it is the difference that decides
     * interop: a peer running the current profile requires that component and
     * refuses a leaf without it. The account signer is needed because the proof
     * covers the leaf's OWN signature key, so the keypair has to be generated,
     * authorized, and only then built into a leaf — a proof cannot be attached
     * afterwards to a finished leaf.
     */
    suspend fun generateCurrentProfileKeyPackage(
        signer: NostrSigner,
        dTagSlot: String = KeyPackageUtils.PRIMARY_SLOT,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): KeyPackageBundle {
        // `nostr-welcome-wrap-key-v1.md` "Key generation and independence": a fresh random X-Wing
        // keypair for this KeyPackage alone, unrelated to the account key and the MLS keys.
        val wrapKey = if (AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 in supportedComponents) XWing.generateKeyPair() else null
        val pq = pqKeyPair?.invoke()
        val bundle =
            CurrentProfileGroupFactory.createKeyPackage(signer, true, ciphersuite, supportedComponents, advertiseRatchetTreeReference, wrapKey, supportedCiphersuites, pq) { key ->
                leafComponents?.invoke(key).orEmpty()
            }
        mutex.withLock {
            installIntoSlotUnlocked(dTagSlot, bundle)
            if (wrapKey != null) wrapKeys[bundle.keyPackage.reference().toHexKey()] = wrapKey.privateKey
            persistUnlocked()
        }
        return bundle
    }

    /**
     * Every `0x8014` wrap key a kind 442 Welcome may be sealed to, with the KeyPackage it is bound
     * to (`transports/nostr.md` receiver step 5): the active slots' and the retained ones' still
     * inside their bounds. Never a private (kind 460) KeyPackage's: those carry no wrap key.
     */
    suspend fun welcomeWrapCandidates(): List<Pair<KeyPackageBundle, MarmotPqWelcomeV1.Candidate>> =
        mutex.withLock {
            if (pruneExpiredRetainedUnlocked()) persistUnlocked()
            (activeBundles.values + retainedBundles.values).distinctBy { it.keyPackage.reference().toHexKey() }.mapNotNull { bundle ->
                val ref = bundle.keyPackage.reference()
                val sk = wrapKeys[ref.toHexKey()] ?: return@mapNotNull null
                val pk =
                    (NostrWelcomeWrapKeyV1.presenceIn(bundle.keyPackage) as? NostrWelcomeWrapKeyV1.Presence.Present)?.key?.publicKey
                        ?: return@mapNotNull null
                bundle to MarmotPqWelcomeV1.Candidate(sk.copyOf(), pk, ref)
            }
        }

    /** The Nostr event id [keyPackageRef]'s KeyPackage was last published as, if this device recorded one. */
    suspend fun eventIdForRef(keyPackageRef: ByteArray): HexKey? =
        mutex.withLock {
            val ref = keyPackageRef.toHexKey()
            retainedBundles.entries
                .firstOrNull {
                    it.value.keyPackage
                        .reference()
                        .toHexKey() == ref
                }?.key
                ?: activeBundles.entries
                    .firstOrNull {
                        it.value.keyPackage
                            .reference()
                            .toHexKey() == ref
                    }?.let { (slot, _) ->
                        eventIdToSlot.entries.firstOrNull { it.value == slot }?.key
                    }
        }

    /**
     * Wipe and forget the wrap keys whose bundle is gone. Caller must hold the mutex. Returns whether
     * any went.
     */
    private fun dropOrphanWrapKeysUnlocked(): Boolean {
        val live = (activeBundles.values + retainedBundles.values).mapTo(HashSet()) { it.keyPackage.reference().toHexKey() }
        val orphans = wrapKeys.keys.filter { it !in live }
        orphans.forEach { wrapKeys.remove(it)?.fill(0) }
        return orphans.isNotEmpty()
    }

    /**
     * Get the active bundle for a d-tag slot.
     * Used when processing a Welcome that references one of our KeyPackages.
     */
    suspend fun getBundle(dTagSlot: String): KeyPackageBundle? = mutex.withLock { activeBundles[dTagSlot] }

    /**
     * Find the bundle whose KeyPackage reference matches the given ref.
     * Used when we receive a Welcome and need to find the matching bundle
     * via the MLS-spec KeyPackageRef hash.
     *
     * NOTE: a Marmot Welcome's "e" tag actually carries the *Nostr event id*
     * of the kind:30443 event, NOT the MLS reference hash, so the welcome
     * receive path must use [findBundleByEventId] instead. This function
     * remains for any callers that genuinely need the MLS-ref lookup.
     */
    suspend fun findBundleByRef(keyPackageRef: ByteArray): KeyPackageBundle? =
        mutex.withLock {
            if (pruneExpiredRetainedUnlocked()) persistUnlocked()
            activeBundles.values.find { bundle ->
                bundle.keyPackage.reference().contentEquals(keyPackageRef)
            } ?: retainedBundles.values.find { bundle ->
                bundle.keyPackage.reference().contentEquals(keyPackageRef)
            }
        }

    /**
     * Find the bundle for a KeyPackage that was published as the given
     * Nostr event id (kind:30443). This is the lookup used by Welcome
     * processing — the "e" tag in a [WelcomeEvent] is the Nostr event id.
     *
     * Requires [recordPublishedEventId] to have been called for the slot
     * after the kind:30443 event was signed.
     */
    suspend fun findBundleByEventId(eventId: HexKey): KeyPackageBundle? =
        mutex.withLock {
            if (pruneExpiredRetainedUnlocked()) persistUnlocked()
            val slot = eventIdToSlot[eventId]
            if (slot != null) {
                activeBundles[slot]?.let { return@withLock it }
            }
            retainedBundles[eventId]
        }

    /**
     * Record that the bundle for [dTagSlot] has been published as the
     * kind:30443 event with [eventId]. Call this immediately after signing
     * the event template (the Nostr event id is only known once the event
     * has been signed). The mapping is persisted alongside the bundles so
     * it survives app restart.
     */
    suspend fun recordPublishedEventId(
        dTagSlot: String,
        eventId: HexKey,
    ) = mutex.withLock {
        eventIdToSlot[eventId] = dTagSlot
        persistUnlocked()
    }

    /**
     * Mark a KeyPackage slot as consumed (used in a Welcome).
     * The slot will be included in [pendingRotationSlots] and should be
     * rotated by the caller.
     */
    suspend fun markConsumed(dTagSlot: String) =
        mutex.withLock {
            consumeSlotUnlocked(dTagSlot)
            persistUnlocked()
        }

    /**
     * Mark a slot as consumed by looking up the KeyPackage reference.
     */
    suspend fun markConsumedByRef(keyPackageRef: ByteArray) =
        mutex.withLock {
            val entry =
                activeBundles.entries.find { (_, bundle) ->
                    bundle.keyPackage.reference().contentEquals(keyPackageRef)
                }
            if (entry != null) {
                consumeSlotUnlocked(entry.key)
                persistUnlocked()
            } else if (markRetainedConsumedUnlocked { it.keyPackage.reference().contentEquals(keyPackageRef) }) {
                persistUnlocked()
            }
        }

    /**
     * Mark a slot as consumed by Nostr event id (the value carried by the
     * Welcome's "e" tag). Companion to [findBundleByEventId].
     */
    suspend fun markConsumedByEventId(eventId: HexKey) =
        mutex.withLock {
            val slot = eventIdToSlot[eventId]
            if (slot != null) {
                consumeSlotUnlocked(slot)
                persistUnlocked()
            } else if (retainedBundles[eventId] != null && markRetainedConsumedUnlocked { it === retainedBundles[eventId] }) {
                persistUnlocked()
            }
        }

    /**
     * A Welcome was processed against a RETAINED bundle (one whose slot has
     * already moved on). It is consumed now, so the replacement grace period
     * bounds it from here. Caller must hold the mutex.
     */
    private fun markRetainedConsumedUnlocked(matches: (KeyPackageBundle) -> Boolean): Boolean {
        var changed = false
        for ((eventId, bundle) in retainedBundles) {
            if (!matches(bundle)) continue
            val info = retainedInfo.getOrPut(eventId) { RetainedInfo(slot = "", consumed = false, replacedAt = TimeUtils.now()) }
            if (!info.consumed) {
                info.consumed = true
                changed = true
            }
        }
        if (changed) pruneExpiredRetainedUnlocked()
        return changed
    }

    /**
     * Record that [replacementEventId], the KeyPackage now published in
     * [dTagSlot], was confirmed by at least one relay. Starts the 24-hour grace
     * period for every bundle that slot retained, after which a consumed one's
     * private keys are deleted (`foundation/key-packages.md`).
     *
     * Call it when the publish is acknowledged, not when it is queued: the
     * bound runs from confirmed publication, and a replacement that never
     * lands leaves the old KeyPackage the one inviters still find.
     */
    suspend fun confirmReplacementPublished(
        dTagSlot: String,
        replacementEventId: HexKey,
        confirmedAt: Long = TimeUtils.now(),
    ) = mutex.withLock {
        var changed = false
        for ((eventId, info) in retainedInfo) {
            if (eventId == replacementEventId || info.slot != dTagSlot || info.replacedAt != null) continue
            info.replacedAt = confirmedAt
            changed = true
        }
        if (changed) {
            pruneExpiredRetainedUnlocked()
            persistUnlocked()
        }
    }

    /**
     * Retire the bundle in [dTagSlot] and schedule the slot for a fresh
     * publication. Caller must hold the mutex.
     *
     * A KeyPackage that advertises LastResort (`0x000A`) is reusable by
     * contract — OpenMLS keeps its bundle on the Welcome path and MDK invites
     * from a cached copy — so its private keys move to [retainedBundles],
     * still reachable by every event id that published it. Anything else is
     * single-use: the keys go, so a compromise later cannot reopen the Welcome
     * that consumed them.
     */
    private fun consumeSlotUnlocked(dTagSlot: String) {
        val consumed = activeBundles.remove(dTagSlot)
        val staleEventIds = eventIdToSlot.entries.filter { it.value == dTagSlot }.map { it.key }
        if (consumed != null && consumed.keyPackage.isLastResort()) {
            for (staleEventId in staleEventIds) {
                // Re-insert so the most recently consumed entry sorts last and
                // survives eviction the longest.
                retainedBundles.remove(staleEventId)
                retainedBundles[staleEventId] = consumed
                retainedInfo[staleEventId] = RetainedInfo(slot = dTagSlot, consumed = true, replacedAt = null)
            }
            pruneExpiredRetainedUnlocked()
            evictOverflowUnlocked()
        }
        staleEventIds.forEach { eventIdToSlot.remove(it) }
        pendingRotations.add(dTagSlot)
    }

    /**
     * Delete the private keys of every retained bundle past its bound, and save
     * the result. The deletion has to reach the store: a key dropped from memory
     * but still in the snapshot outlives the bound the spec sets
     * (`foundation/key-packages.md`). Cheap when nothing is due, so the client
     * calls it on a clock.
     */
    suspend fun pruneExpired() =
        mutex.withLock {
            if (pruneExpiredRetainedUnlocked()) persistUnlocked()
        }

    /**
     * Drop retained bundles whose private keys must go, and say whether any went:
     * - past the KeyPackage's own `not_after`, since no peer may invite with an
     *   expired KeyPackage; or
     * - consumed, and more than [REPLACEMENT_GRACE_SECONDS] past the confirmed
     *   publication of its replacement (`foundation/key-packages.md`: "Local
     *   retention policy MUST NOT extend either bound").
     *
     * Caller must hold the mutex.
     */
    private fun pruneExpiredRetainedUnlocked(): Boolean {
        val now = TimeUtils.now()
        val expired =
            retainedBundles.entries
                .filter { (eventId, bundle) ->
                    val notAfter =
                        bundle.keyPackage.leafNode.lifetime
                            ?.notAfter
                    if (notAfter != null && now > notAfter) return@filter true
                    val info = retainedInfo[eventId] ?: return@filter false
                    val replacedAt = info.replacedAt ?: return@filter false
                    info.consumed && now >= replacedAt + REPLACEMENT_GRACE_SECONDS
                }.map { it.key }
        expired.forEach {
            retainedBundles.remove(it)
            retainedInfo.remove(it)
        }
        return expired.isNotEmpty()
    }

    /**
     * Install [bundle] as the active bundle for [dTagSlot], replacing whatever
     * was there. Used by callers that mint a KeyPackage themselves (tests, and
     * any flow that builds a bundle outside this manager) and still want the
     * manager to own its lifecycle.
     */
    suspend fun installBundle(
        dTagSlot: String,
        bundle: KeyPackageBundle,
    ) = mutex.withLock {
        installIntoSlotUnlocked(dTagSlot, bundle)
        persistUnlocked()
    }

    /**
     * Install [bundle] at [dTagSlot], retaining whatever it displaces.
     *
     * The displaced bundle's kind:30443 is still on relays — regenerating a
     * slot publishes a NEW addressable event only once the caller sends it, and
     * a send that never lands, or lands while a peer is already holding the
     * older KeyPackage, leaves that older one live. So its keys move to
     * [retainedBundles] rather than being dropped.
     *
     * Its event ids also leave [eventIdToSlot]. That index answers
     * "which slot backs this id", and after this call the honest answer is
     * "none" — leaving it would make [findBundleByEventId] resolve the id
     * through the slot to the bundle that just *replaced* it, handing the
     * Welcome path keys that cannot open the message it is holding.
     *
     * Caller must hold the mutex.
     */
    private fun installIntoSlotUnlocked(
        dTagSlot: String,
        bundle: KeyPackageBundle,
    ) {
        val displaced = activeBundles.put(dTagSlot, bundle)
        if (displaced == null) return

        val staleEventIds = eventIdToSlot.entries.filter { it.value == dTagSlot }.map { it.key }
        for (staleEventId in staleEventIds) {
            eventIdToSlot.remove(staleEventId)
            // Re-inserted so the most recently displaced entry sorts last and
            // survives eviction the longest, matching [consumeSlotUnlocked].
            retainedBundles.remove(staleEventId)
            retainedBundles[staleEventId] = displaced
            retainedInfo[staleEventId] = RetainedInfo(slot = dTagSlot, consumed = false, replacedAt = null)
        }
        pruneExpiredRetainedUnlocked()
        evictOverflowUnlocked()
    }

    /** Drop the oldest retained bundles past [MAX_RETAINED_BUNDLES]. Caller must hold the mutex. */
    private fun evictOverflowUnlocked() {
        while (retainedBundles.size > MAX_RETAINED_BUNDLES) {
            val oldest = retainedBundles.keys.first()
            retainedBundles.remove(oldest)
            retainedInfo.remove(oldest)
        }
    }

    /**
     * Get the d-tag slots that need rotation (KeyPackage was consumed).
     */
    suspend fun pendingRotationSlots(): Set<String> = mutex.withLock { pendingRotations.toSet() }

    /**
     * Clear a slot from the pending rotation set after a new KeyPackage
     * has been published.
     */
    suspend fun clearPendingRotation(dTagSlot: String) =
        mutex.withLock {
            pendingRotations.remove(dTagSlot)
            persistUnlocked()
        }

    /**
     * Check if any slots need rotation.
     */
    suspend fun needsRotation(): Boolean = mutex.withLock { pendingRotations.isNotEmpty() }

    /**
     * The slots whose active KeyPackage advertises fewer of [supported] than
     * this client supports, i.e. it was minted by an older release.
     * `foundation/key-packages.md`: when the supported set changes a client
     * SHOULD replace its published KeyPackages, so inviters see the new set.
     */
    suspend fun slotsAdvertisingLessThan(supported: Collection<Int>): Set<String> =
        mutex.withLock {
            activeBundles
                .filterValues { bundle ->
                    val advertised =
                        AppDataDictionary
                            .fromExtensions(bundle.keyPackage.leafNode.extensions)
                            ?.let { ComponentsList.supportedOrRequired(it) }
                            .orEmpty()
                    !advertised.containsAll(supported)
                }.keys
        }

    /**
     * The slots whose active KeyPackage lists fewer of [supportedCiphersuites] in its
     * `capabilities.ciphersuites` than this device runs: a primary minted before a suite was turned
     * on, which would hide the new secondary slot from inviters ("Capability advertising").
     */
    suspend fun slotsAdvertisingFewerCiphersuites(): Set<String> =
        mutex.withLock {
            val supported = supportedCiphersuites
            activeBundles
                .filterValues {
                    !it.keyPackage.leafNode.capabilities.ciphersuites
                        .containsAll(supported)
                }.keys
        }

    /**
     * The slots whose active KeyPackage lists in its `capabilities.ciphersuites` a suite other than
     * `0x0001` that this device no longer runs: a primary minted while a suite it has since turned off
     * was on. `foundation/key-packages.md`, "Stopping publication": a device that stops supporting
     * `cs` omits it from subsequent `d_primary` KeyPackages.
     */
    suspend fun slotsAdvertisingDroppedCiphersuites(): Set<String> =
        mutex.withLock {
            val supported = supportedCiphersuites.toSet()
            activeBundles
                .filterValues { bundle ->
                    bundle.keyPackage.cipherSuite in supported &&
                        bundle.keyPackage.leafNode.capabilities.ciphersuites
                            .any { it != MlsCiphersuite.DEFAULT.id && it != bundle.keyPackage.cipherSuite && it !in supported }
                }.keys
        }

    /**
     * The slots whose active KeyPackage is of a ciphersuite this device no longer runs: the secondary
     * slot of a suite it turned off. `foundation/key-packages.md`, "Stopping publication": the device
     * deletes `derive_suite_slot(d_primary, cs)` with the transport's deletion mechanism, then
     * [retireSlots] them.
     */
    suspend fun slotsOfDroppedCiphersuites(): Set<String> =
        mutex.withLock {
            val supported = supportedCiphersuites.toSet()
            // A consumed one too: its slot waits in the pending rotations, its copy still on relays.
            activeBundles.filterValues { it.keyPackage.cipherSuite !in supported }.keys +
                pendingRotations.filter { slot -> droppedSuiteOfSlotUnlocked(slot) != null }
        }

    /**
     * The ciphersuite whose derived secondary slot of this device's primary [dTagSlot] is, when
     * this device no longer runs it; null for the primary, a slot of a supported suite, and any
     * other slot. Caller holds the mutex.
     */
    private fun droppedSuiteOfSlotUnlocked(dTagSlot: String): MlsCiphersuite? {
        val primary = namedSlotDTags[KeyPackageUtils.PRIMARY_SLOT] ?: return null
        return MlsCiphersuite.entries.firstOrNull {
            it != MlsCiphersuite.DEFAULT && it.id !in supportedCiphersuites && KeyPackageSlots.deriveSuiteSlotHex(primary, it.id) == dTagSlot
        }
    }

    /**
     * Stop publishing into [slots], whose deletion a relay took: each leaves the active slots and
     * the pending rotations, so no pass mints into it again. Its keys move to the retained bundles,
     * as a displaced KeyPackage's do: deletion does not revoke, and a Welcome built from a copy
     * fetched before it still opens until the KeyPackage's `not_after`.
     */
    suspend fun retireSlots(slots: Collection<String>) =
        mutex.withLock {
            var changed = false
            for (slot in slots) {
                // A consumed slot has no active bundle, only its pending rotation.
                if (pendingRotations.remove(slot)) changed = true
                val retired = activeBundles.remove(slot) ?: continue
                changed = true
                val eventIds = eventIdToSlot.entries.filter { it.value == slot }.map { it.key }
                for (eventId in eventIds) {
                    eventIdToSlot.remove(eventId)
                    retainedBundles.remove(eventId)
                    retainedBundles[eventId] = retired
                    retainedInfo[eventId] = RetainedInfo(slot = slot, consumed = false, replacedAt = null)
                }
            }
            if (changed) {
                pruneExpiredRetainedUnlocked()
                evictOverflowUnlocked()
                persistUnlocked()
            }
        }

    /**
     * The ciphersuite of the KeyPackages published in [dTagSlot]: the suite whose derived secondary
     * slot of this device's primary slot it is, else `0x0001` (the primary slot, and every slot that
     * is not a derived one).
     */
    suspend fun ciphersuiteOfSlot(dTagSlot: String): MlsCiphersuite =
        mutex.withLock {
            // Never 0x0001 into a derived secondary slot ("MUST NOT publish 0x0001 into a derived
            // secondary slot"): the slot of a suite turned off is deleted, not minted into.
            droppedSuiteOfSlotUnlocked(dTagSlot)?.let { throw IllegalStateException("slot $dTagSlot belongs to ${it.code}, which this device no longer runs") }
            val primary = namedSlotDTags[KeyPackageUtils.PRIMARY_SLOT] ?: return@withLock MlsCiphersuite.DEFAULT
            supportedCiphersuites
                .asSequence()
                .filter { it != MlsCiphersuite.DEFAULT.id }
                .firstOrNull { KeyPackageSlots.deriveSuiteSlotHex(primary, it) == dTagSlot }
                ?.let { MlsCiphersuite.fromId(it) }
                ?: MlsCiphersuite.DEFAULT
        }

    /**
     * The derived secondary slot of each supported ciphersuite other than `0x0001` that holds no
     * active KeyPackage yet, keyed by ciphersuite; empty while the primary slot has none.
     */
    suspend fun secondarySlotsToFill(): Map<MlsCiphersuite, String> =
        mutex.withLock {
            val primary = namedSlotDTags[KeyPackageUtils.PRIMARY_SLOT] ?: return@withLock emptyMap()
            if (primary !in activeBundles && primary !in pendingRotations) return@withLock emptyMap()
            supportedCiphersuites
                .filter { it != MlsCiphersuite.DEFAULT.id }
                .mapNotNull { id -> MlsCiphersuite.fromId(id)?.let { it to KeyPackageSlots.deriveSuiteSlotHex(primary, id) } }
                .filter { (_, slot) -> slot !in activeBundles && slot !in pendingRotations }
                .toMap()
        }

    /**
     * The slots whose active KeyPackage does not carry a verified `0x8011` for [pqPublicKey]: minted
     * before post-quantum identities, or under a seed that was since lost or replaced. Empty when
     * [pqPublicKey] is null.
     */
    suspend fun slotsWithStalePqKey(pqPublicKey: ByteArray?): Set<String> {
        if (pqPublicKey == null) return emptySet()
        return mutex.withLock {
            activeBundles
                .filterValues { bundle ->
                    val leaf = bundle.keyPackage.leafNode
                    val suite = AccountIdentityProofV2.ciphersuiteOf(bundle.keyPackage) ?: return@filterValues false
                    AccountIdentityProofs.verifiedPqPubKey(leaf, suite)?.contentEquals(pqPublicKey) != true
                }.keys
        }
    }

    /**
     * Check if there are any active (non-consumed) KeyPackage bundles.
     * Returns true if at least one slot has been generated and not yet consumed.
     */
    suspend fun hasActiveKeyPackages(): Boolean = mutex.withLock { activeBundles.isNotEmpty() }

    /**
     * Rotate a consumed slot: generate a new KeyPackage for the same d-tag.
     *
     * @param identity the user's identity bytes
     * @param dTagSlot the slot to rotate
     * @return the new [KeyPackageBundle] ready for publishing
     */
    suspend fun rotateSlot(
        identity: ByteArray,
        dTagSlot: String,
    ): KeyPackageBundle {
        val bundle = generateKeyPackage(identity, dTagSlot)
        mutex.withLock {
            pendingRotations.remove(dTagSlot)
            persistUnlocked()
        }
        return bundle
    }

    /**
     * Check if a KeyPackage should be proactively rotated based on age.
     *
     * MIP-00 recommends rotating KeyPackages periodically even if they
     * haven't been consumed, to limit the exposure window.
     *
     * @param createdAtSeconds the KeyPackage event's created_at timestamp
     * @param nowSeconds current time in seconds
     * @return true if the KeyPackage should be rotated
     */
    fun shouldRotateByAge(
        createdAtSeconds: Long,
        nowSeconds: Long,
    ): Boolean = (nowSeconds - createdAtSeconds) > MAX_KEY_PACKAGE_AGE_SECONDS

    private fun buildKeyPackageLeafNode(
        encryptionKey: ByteArray,
        signatureKey: ByteArray,
        identity: ByteArray,
        signingKey: ByteArray,
    ): LeafNode {
        val now = TimeUtils.now()
        val unsigned =
            LeafNode(
                encryptionKey = encryptionKey,
                signatureKey = signatureKey,
                credential = Credential.Basic(identity),
                capabilities = MarmotCapabilities.mipKeyPackageLeaf(),
                leafNodeSource = LeafNodeSource.KEY_PACKAGE,
                lifetime = Lifetime(notBefore = now, notAfter = now + KEY_PACKAGE_LIFETIME_SECONDS),
                extensions = emptyList(),
                signature = ByteArray(0),
            )

        val tbs = unsigned.encodeTbs(groupId = null, leafIndex = null)
        val signature = MlsCryptoProvider.signWithLabel(signingKey, "LeafNodeTBS", tbs)
        return unsigned.copy(signature = signature)
    }

    companion object {
        /** KeyPackage lifetime: 30 days */
        const val KEY_PACKAGE_LIFETIME_SECONDS = 30L * 24 * 60 * 60

        /** Proactive rotation after 7 days even if not consumed */
        const val MAX_KEY_PACKAGE_AGE_SECONDS = 7L * 24 * 60 * 60

        /**
         * How many consumed last-resort bundles to keep private keys for.
         * Each one is a KeyPackage a peer may still be inviting us with from
         * its own cache; the bound keeps a long-lived account from carrying
         * every init key it ever published.
         */
        const val MAX_RETAINED_BUNDLES = 8

        /**
         * How long a consumed last-resort KeyPackage keeps its private keys
         * after its replacement is confirmed published: 24 hours, per
         * `foundation/key-packages.md` ("replacement grace period").
         */
        const val REPLACEMENT_GRACE_SECONDS = 24L * 60 * 60

        /**
         * On-disk snapshot format version for [KeyPackageBundleStore].
         * v1: bundles + pendingRotations
         * v2: + eventIdToSlot map (so welcome lookup by Nostr event id works)
         * v3: + namedSlotDTags map (per MIP-00, d-tags are random 64-char hex, persisted here)
         * v4: capabilities fixed (0xF2EE, 0x000A extensions + 0x000A proposals; LastResort extension on KP)
         * v5: + retainedBundles map (consumed last-resort KeyPackages stay reusable)
         *     + trailing retained-bundle info (slot, consumed, replacement confirmed at), read only
         *       when present so earlier v5 snapshots still load
         */
        private const val SNAPSHOT_VERSION = 5
    }
}
