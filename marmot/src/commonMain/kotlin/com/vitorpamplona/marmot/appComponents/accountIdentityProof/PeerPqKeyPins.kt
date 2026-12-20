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
package com.vitorpamplona.marmot.appComponents.accountIdentityProof

import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/** Where [PeerPqKeyPins] keeps its state, as one blob the app encrypts at rest. */
interface PeerPqKeyPinStore {
    /** The saved blob, null when none was ever saved. Throws when the store cannot answer. */
    suspend fun load(): ByteArray?

    suspend fun save(bytes: ByteArray)
}

/** A [PeerPqKeyPinStore] in memory. */
class InMemoryPeerPqKeyPinStore : PeerPqKeyPinStore {
    @Volatile
    private var bytes: ByteArray? = null

    override suspend fun load(): ByteArray? = bytes?.copyOf()

    override suspend fun save(bytes: ByteArray) {
        this.bytes = bytes.copyOf()
    }
}

/** A peer's post-quantum key differs from the one this device pinned, and the user has not confirmed it. */
class PeerPqKeyUnconfirmedException(
    val alerts: List<PeerPqKeyPins.Alert>,
) : IllegalStateException(
        "peer_pq_key_unconfirmed: " +
            alerts.joinToString { "${it.account.take(8)}… now presents another post-quantum key" },
    )

/**
 * Trust on first use for peers' post-quantum account keys (`account-identity-proof-v3.md`,
 * "Post-quantum key pinning"), as MDK's `peer_pq_keys` does it (marmot#562, mdk#4306).
 *
 * An account's devices share one key only once the seed reaches them over a post-quantum device
 * group (kind 478); until then each shows its own, and nothing a peer sees tells a sibling's key
 * from a substituted one. So a pin maps a peer account to a SET of SHA-256 hashes of `pq_pubkey`s:
 * every key its verified `0x8011`s carried in this device's first observation of it (one
 * KeyPackage selection, [checkKeyPackages], or one group's leaves, [scanGroup]). Afterwards:
 *
 * - a KeyPackage of that account with a key outside the set, or with none, is refused until the
 *   user confirms ([checkKeyPackages], source [AlertSource.KEY_PACKAGE]);
 * - a Welcome whose tree holds a leaf of that account with a key outside the set, or with no
 *   verified key, is held, not joined ([welcomeConflicts], source [AlertSource.WELCOME]);
 * - a Commit that leaves such a leaf, adds a leaf of that account with no verified key, or takes
 *   `0x8011` off a leaf that carried it, still applies (every member must agree on the epoch), and
 *   raises an alert ([scanGroup], source [AlertSource.COMMIT]).
 *
 * A leaf that moves from one pinned key to another (a device taking its account's key) raises
 * nothing; the key it left is superseded and leaves the set once no scanned leaf carries it.
 * [confirm] adds the key an account now shows to its set; [dismiss] drops an alert and keeps the
 * set. The own account is never pinned. Alerts are capped at [MAX_ALERTS], oldest dropped first.
 */
class PeerPqKeyPins(
    private val store: PeerPqKeyPinStore?,
    private val ownAccount: HexKey,
) {
    class Pin(
        val account: HexKey,
        /** The key most recently pinned for the account; one of [pqPubKeyHashes]. */
        val pqPubKeyHash: HexKey,
        val pinnedAt: Long,
        /** True when the user confirmed [pqPubKeyHash] after a change, false for a first-use pin. */
        val confirmed: Boolean,
        /** Every key pinned for the account: one per device seen at first contact, and each confirmed. */
        val pqPubKeyHashes: Set<HexKey> = setOf(pqPubKeyHash),
        /** Keys of [pqPubKeyHashes] a leaf moved off to another pinned key; dropped once no leaf carries them. */
        val superseded: Set<HexKey> = emptySet(),
    ) {
        /** The 3.x constructor, from before an account pinned a set of keys. */
        constructor(account: HexKey, pqPubKeyHash: HexKey, pinnedAt: Long, confirmed: Boolean) :
            this(account, pqPubKeyHash, pinnedAt, confirmed, setOf(pqPubKeyHash), emptySet())

        operator fun contains(hash: HexKey?): Boolean = hash != null && hash in pqPubKeyHashes

        internal fun copy(
            pqPubKeyHashes: Set<HexKey> = this.pqPubKeyHashes,
            superseded: Set<HexKey> = this.superseded,
        ) = Pin(account, pqPubKeyHash, pinnedAt, confirmed, pqPubKeyHashes, superseded)
    }

    enum class AlertKind {
        /** The account presents a post-quantum key other than its pin: a possible key substitution. */
        KEY_CHANGED,

        /** A leaf that carried a post-quantum proof now carries none: a possible downgrade. */
        DOWNGRADE,
    }

    enum class AlertSource { KEY_PACKAGE, WELCOME, COMMIT }

    class Alert(
        val account: HexKey,
        val kind: AlertKind,
        val source: AlertSource,
        /** The group the leaf is in; null for a KeyPackage. */
        val groupId: HexKey?,
        val pinnedHash: HexKey?,
        /** The key now shown; null for a downgrade or a KeyPackage without `0x8011`. */
        val observedHash: HexKey?,
        val raisedAt: Long,
    ) {
        internal val key: String get() = "$account|${observedHash ?: "-"}|${groupId ?: "-"}|$kind"
    }

    /** What one leaf of a group shows: [pqPubKeyHash] is null when it carries no verified `0x8011`. */
    class LeafObservation(
        val leafIndex: Int,
        val account: HexKey,
        val pqPubKeyHash: HexKey?,
    )

    private class LeafState(
        val account: HexKey,
        val pqPubKeyHash: HexKey?,
        /** The leaf carried `0x8011` at some scan since it took this index. */
        val carried: Boolean,
    )

    private val mutex = Mutex()
    private val pinsFlow = MutableStateFlow<Map<HexKey, Pin>>(emptyMap())
    private val alertsFlow = MutableStateFlow<List<Alert>>(emptyList())
    private var leaves: Map<HexKey, Map<Int, LeafState>> = emptyMap()

    @Volatile
    private var unavailable: String? = null

    val pins: StateFlow<Map<HexKey, Pin>> = pinsFlow.asStateFlow()
    val alerts: StateFlow<List<Alert>> = alertsFlow.asStateFlow()

    /** Why the store could not be read at [restore], or null. Checks fail closed while it is set. */
    val unavailableReason: String? get() = unavailable

    suspend fun restore() =
        mutex.withLock {
            val bytes =
                try {
                    store?.load()
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    unavailable = "The post-quantum key pins could not be read: ${e.message}"
                    return@withLock
                }
            // A blob in a format this release does not know (a newer one, after a downgrade) fails
            // closed, and is never overwritten with the empty pins that reading nothing would leave.
            unavailable = if (bytes == null || decode(bytes.decodeToString())) null else "The post-quantum key pins are in a format this release cannot read"
        }

    fun pinFor(account: HexKey): Pin? = pinsFlow.value[account]

    fun alertsFor(groupId: HexKey): List<Alert> = alertsFlow.value.filter { it.groupId == groupId }

    /** Groups whose last scan saw [account]'s leaf, with the key hash it showed there. */
    fun observedIn(account: HexKey): Map<HexKey, HexKey?> =
        buildMap {
            for ((groupId, byLeaf) in leaves) {
                byLeaf.values.firstOrNull { it.account == account }?.let { put(groupId, it.pqPubKeyHash) }
            }
        }

    private fun requireAvailable() {
        unavailable?.let { throw IllegalStateException(it) }
    }

    /**
     * Whether this device may invite [account]'s KeyPackage that shows [observedHash] (null: no
     * verified `0x8011`): [checkKeyPackages] of that one KeyPackage.
     */
    suspend fun checkKeyPackage(
        account: HexKey,
        observedHash: HexKey?,
        now: Long = TimeUtils.now(),
    ): Alert? = checkKeyPackages(account, listOf(observedHash), now).firstOrNull()

    /**
     * Whether this device may invite [account]'s KeyPackages of one selection, which show
     * [observedHashes] (null: no verified `0x8011`). First contact pins every key shown and returns
     * nothing; a key of the set passes, and once every one passes the account's KeyPackage alerts
     * go; each key outside the set (or a KeyPackage without one while pinned) raises a
     * [AlertSource.KEY_PACKAGE] alert, returned, and the caller refuses.
     */
    suspend fun checkKeyPackages(
        account: HexKey,
        observedHashes: List<HexKey?>,
        now: Long = TimeUtils.now(),
    ): List<Alert> =
        mutex.withLock {
            requireAvailable()
            if (account == ownAccount) return@withLock emptyList()
            val pin = pinsFlow.value[account]
            if (pin == null) {
                val shown = observedHashes.filterNotNull().distinct()
                if (shown.isNotEmpty()) {
                    pinAllUnlocked(account, shown, now)
                    persistUnlocked()
                }
                return@withLock emptyList()
            }
            val conflicts =
                observedHashes.distinct().filterNot { it in pin }.map { observed ->
                    val kind = if (observed == null) AlertKind.DOWNGRADE else AlertKind.KEY_CHANGED
                    Alert(account, kind, AlertSource.KEY_PACKAGE, null, pin.pqPubKeyHash, observed, now)
                }
            if (conflicts.isEmpty()) {
                val before = alertsFlow.value
                alertsFlow.value = before.filterNot { it.account == account && it.source == AlertSource.KEY_PACKAGE }
                if (alertsFlow.value.size != before.size) persistUnlocked()
                return@withLock emptyList()
            }
            conflicts.forEach { raiseUnlocked(it) }
            persistUnlocked()
            conflicts
        }

    /** The leaves of a Welcome's tree whose key conflicts with a pin: non-empty means hold the Welcome. */
    fun welcomeConflicts(
        groupId: HexKey,
        leaves: List<LeafObservation>,
        now: Long = TimeUtils.now(),
    ): List<Alert> {
        requireAvailable()
        val pins = pinsFlow.value
        return leaves
            .mapNotNull { leaf ->
                if (leaf.account == ownAccount) return@mapNotNull null
                val pin = pins[leaf.account] ?: return@mapNotNull null
                if (leaf.pqPubKeyHash in pin) return@mapNotNull null
                // A leaf of a pinned account without a verified 0x8011 holds the Welcome as a different
                // key does (marmot#564): an invalid optional proof counts as missing.
                val kind = if (leaf.pqPubKeyHash == null) AlertKind.DOWNGRADE else AlertKind.KEY_CHANGED
                Alert(leaf.account, kind, AlertSource.WELCOME, groupId, pin.pqPubKeyHash, leaf.pqPubKeyHash, now)
            }.distinctBy { it.key }
    }

    /** Records [alerts] (a held Welcome's). */
    suspend fun raise(alerts: List<Alert>) =
        mutex.withLock {
            if (alerts.isEmpty()) return@withLock
            alerts.forEach { raiseUnlocked(it) }
            persistUnlocked()
        }

    /**
     * Scan [groupId]'s current [leaves] after a join or a Commit: pin keys seen first here, alert on a
     * leaf whose key differs from its account's pin, and — unless this is the group's first scan or
     * [raiseDowngrades] is false — on a leaf that carried `0x8011` and no longer does. Returns the new
     * alerts.
     */
    suspend fun scanGroup(
        groupId: HexKey,
        leaves: List<LeafObservation>,
        source: AlertSource,
        raiseDowngrades: Boolean = true,
        now: Long = TimeUtils.now(),
    ): List<Alert> =
        mutex.withLock {
            if (unavailable != null) return@withLock emptyList()
            val previous = this.leaves[groupId]
            val pinsBefore = pinsFlow.value
            val raised = ArrayList<Alert>()
            val next = HashMap<Int, LeafState>()
            // First contact pins every key the account shows in this one observation.
            leaves
                .filter { it.account != ownAccount && it.pqPubKeyHash != null && pinsFlow.value[it.account] == null }
                .groupBy { it.account }
                .forEach { (account, shown) -> pinAllUnlocked(account, shown.mapNotNull { it.pqPubKeyHash }.distinct(), now) }
            for (leaf in leaves) {
                val before = previous?.get(leaf.leafIndex)?.takeIf { it.account == leaf.account }
                next[leaf.leafIndex] = LeafState(leaf.account, leaf.pqPubKeyHash, (before?.carried == true) || leaf.pqPubKeyHash != null)
                if (leaf.account == ownAccount) continue
                val pin = pinsFlow.value[leaf.account]
                if (leaf.pqPubKeyHash != null) {
                    if (pin != null && leaf.pqPubKeyHash !in pin) {
                        raised += Alert(leaf.account, AlertKind.KEY_CHANGED, source, groupId, pin.pqPubKeyHash, leaf.pqPubKeyHash, now)
                    } else if (pin != null && before?.pqPubKeyHash != null && before.pqPubKeyHash != leaf.pqPubKeyHash && before.pqPubKeyHash in pin) {
                        // Moved between two pinned keys: the new one is the latest, and the old one goes
                        // once no leaf carries it.
                        val moved = Pin(leaf.account, leaf.pqPubKeyHash, pin.pinnedAt, pin.confirmed, pin.pqPubKeyHashes, pin.superseded - leaf.pqPubKeyHash + before.pqPubKeyHash)
                        pinsFlow.value = pinsFlow.value + (leaf.account to moved)
                    }
                } else if (raiseDowngrades && previous != null && (before?.carried == true || (before == null && pin != null))) {
                    // A replacement that lost its verified 0x8011, or a new leaf of a pinned account
                    // without one (an Add lacking v3, marmot#564). A routine replacement of a leaf that
                    // never carried one raises nothing.
                    raised += Alert(leaf.account, AlertKind.DOWNGRADE, source, groupId, pin?.pqPubKeyHash, null, now)
                    // Reported once: a later Commit that leaves the leaf as it is raises nothing, so a
                    // dismissed or confirmed downgrade stays so. A key that comes back and goes again alerts again.
                    next[leaf.leafIndex] = LeafState(leaf.account, null, carried = false)
                }
            }
            val leavesChanged = !sameLeaves(previous, next)
            this.leaves = this.leaves + (groupId to next)
            // A key no leaf carries any more can only go when some leaf changed.
            if (leavesChanged) pruneSupersededUnlocked()
            val fresh = raised.filter { r -> alertsFlow.value.none { it.key == r.key } }
            fresh.forEach { raiseUnlocked(it) }
            // Runs after every Commit of every group: the whole state is written only when it changed.
            if (leavesChanged || fresh.isNotEmpty() || pinsFlow.value != pinsBefore) persistUnlocked()
            fresh
        }

    private fun sameLeaves(
        a: Map<Int, LeafState>?,
        b: Map<Int, LeafState>,
    ): Boolean =
        a != null &&
            a.size == b.size &&
            b.all { (index, leaf) ->
                val other = a[index]
                other != null && other.account == leaf.account && other.pqPubKeyHash == leaf.pqPubKeyHash && other.carried == leaf.carried
            }

    /**
     * The user confirmed [observedHash] as one of [account]'s keys: it joins the account's set (null
     * clears the set). Its alerts for that key go away; leaves of the account elsewhere that show a
     * key still outside the set raise new ones.
     */
    suspend fun confirm(
        account: HexKey,
        observedHash: HexKey?,
        now: Long = TimeUtils.now(),
    ) = mutex.withLock {
        requireAvailable()
        require(account != ownAccount) { "The own account is never pinned" }
        Log.i("PeerPqKeyPins") { "pq key confirmed for $account: ${observedHash ?: "none"}" }
        if (observedHash == null) {
            pinsFlow.value = pinsFlow.value - account
        } else {
            val pin = pinsFlow.value[account]
            pinsFlow.value = pinsFlow.value +
                (
                    account to
                        Pin(
                            account,
                            observedHash,
                            now,
                            confirmed = true,
                            pqPubKeyHashes = pin?.pqPubKeyHashes.orEmpty() + observedHash,
                            superseded = pin?.superseded.orEmpty() - observedHash,
                        )
                )
        }

        // The alerts for the key confirmed go, and the account's downgrades that no longer hold. A group
        // whose leaf of the account still carries no key keeps its downgrade until its own answer (with
        // null, clearing the pins accepts every missing key); one from a KeyPackage is raised again by
        // the next KeyPackage that still lacks a key.
        fun stillMissing(alert: Alert) = alert.groupId != null && leaves[alert.groupId]?.values?.any { it.account == account && it.pqPubKeyHash == null } == true
        alertsFlow.value =
            alertsFlow.value.filterNot {
                it.account == account && (it.observedHash == observedHash || (it.kind == AlertKind.DOWNGRADE && !stillMissing(it)))
            }
        val pin = pinsFlow.value[account]
        if (pin != null) {
            // Leaves of the account elsewhere that show a key still outside the set keep alerting.
            for ((groupId, byLeaf) in leaves) {
                for (leaf in byLeaf.values) {
                    if (leaf.account != account || leaf.pqPubKeyHash == null || leaf.pqPubKeyHash in pin) continue
                    val alert = Alert(account, AlertKind.KEY_CHANGED, AlertSource.COMMIT, groupId, observedHash, leaf.pqPubKeyHash, now)
                    if (alertsFlow.value.none { it.key == alert.key }) raiseUnlocked(alert)
                }
            }
        }
        persistUnlocked()
    }

    /** Drops [alert] and keeps the pin as it is. */
    suspend fun dismiss(alert: Alert) =
        mutex.withLock {
            Log.i("PeerPqKeyPins") { "pq key alert dismissed for ${alert.account} in ${alert.groupId}" }
            alertsFlow.value = alertsFlow.value.filterNot { it.key == alert.key }
            persistUnlocked()
        }

    /** Forgets what the scans saw in [groupId] (the group was left or reset); pins stay. */
    suspend fun forgetGroup(groupId: HexKey) =
        mutex.withLock {
            leaves = leaves - groupId
            alertsFlow.value = alertsFlow.value.filterNot { it.groupId == groupId }
            persistUnlocked()
        }

    /** First contact: [hashes], every key the account showed in one observation, become its set. */
    private fun pinAllUnlocked(
        account: HexKey,
        hashes: List<HexKey>,
        now: Long,
    ) {
        pinsFlow.value = pinsFlow.value + (account to Pin(account, hashes.last(), now, confirmed = false, pqPubKeyHashes = hashes.toSet()))
    }

    /** Drops each superseded key no scanned leaf carries any more; the latest key always stays. */
    private fun pruneSupersededUnlocked() {
        val carried = leaves.values.flatMap { byLeaf -> byLeaf.values.mapNotNull { it.pqPubKeyHash } }.toSet()
        pinsFlow.value =
            pinsFlow.value.mapValues { (_, pin) ->
                val gone = pin.superseded.filter { it !in carried && it != pin.pqPubKeyHash }.toSet()
                if (gone.isEmpty()) pin else pin.copy(pqPubKeyHashes = pin.pqPubKeyHashes - gone, superseded = pin.superseded - gone)
            }
    }

    private fun raiseUnlocked(alert: Alert) {
        Log.w("PeerPqKeyPins") { "pq key alert ${alert.kind} from ${alert.source} for ${alert.account} in ${alert.groupId}" }
        val kept = alertsFlow.value.filterNot { it.key == alert.key } + alert
        alertsFlow.value = if (kept.size > MAX_ALERTS) kept.takeLast(MAX_ALERTS) else kept
    }

    private suspend fun persistUnlocked() {
        val store = store ?: return
        // What could not be read is never replaced by what this run holds.
        if (unavailable != null) return
        try {
            store.save(encode().encodeToByteArray())
        } catch (e: Exception) {
            // Kept in memory; the next change writes again.
            Log.w("PeerPqKeyPins", "Could not save the post-quantum key pins", e)
        }
    }

    private fun encode(): String =
        buildString {
            append(FORMAT).append('\n')
            for (pin in pinsFlow.value.values) {
                append("P\t")
                    .append(pin.account)
                    .append('\t')
                    .append(pin.pqPubKeyHash)
                    .append('\t')
                    .append(pin.pinnedAt)
                    .append('\t')
                    .append(if (pin.confirmed) 1 else 0)
                    .append('\n')
                // The rest of the set, on lines a release that pinned one key skips.
                for (other in pin.pqPubKeyHashes - pin.pqPubKeyHash) {
                    append("K\t")
                        .append(pin.account)
                        .append('\t')
                        .append(other)
                        .append('\t')
                        .append(if (other in pin.superseded) 1 else 0)
                        .append('\n')
                }
            }
            for (a in alertsFlow.value) {
                append("A\t")
                    .append(a.account)
                    .append('\t')
                    .append(a.kind.name)
                    .append('\t')
                    .append(a.source.name)
                    .append('\t')
                    .append(a.groupId ?: "-")
                    .append('\t')
                    .append(a.pinnedHash ?: "-")
                    .append('\t')
                    .append(a.observedHash ?: "-")
                    .append('\t')
                    .append(a.raisedAt)
                    .append('\n')
            }
            for ((groupId, byLeaf) in leaves) {
                for ((index, leaf) in byLeaf) {
                    append("L\t")
                        .append(groupId)
                        .append('\t')
                        .append(index)
                        .append('\t')
                        .append(leaf.account)
                        .append('\t')
                        .append(leaf.pqPubKeyHash ?: "-")
                        .append('\t')
                        .append(if (leaf.carried) 1 else 0)
                        .append('\n')
                }
            }
        }

    /** Reads [text] into this instance; false, changing nothing, when it is not [FORMAT]. */
    private fun decode(text: String): Boolean {
        val lines = text.split('\n')
        if (lines.firstOrNull() != FORMAT) return false
        val pins = HashMap<HexKey, Pin>()
        val alerts = ArrayList<Alert>()
        val leaves = HashMap<HexKey, HashMap<Int, LeafState>>()
        val others = ArrayList<List<String>>()

        fun opt(s: String) = if (s == "-") null else s
        for (line in lines.drop(1)) {
            val f = line.split('\t')
            try {
                when (f.firstOrNull()) {
                    "P" -> pins[f[1]] = Pin(f[1], f[2], f[3].toLong(), f[4] == "1")
                    "A" -> alerts += Alert(f[1], AlertKind.valueOf(f[2]), AlertSource.valueOf(f[3]), opt(f[4]), opt(f[5]), opt(f[6]), f[7].toLong())
                    "L" -> leaves.getOrPut(f[1]) { HashMap() }[f[2].toInt()] = LeafState(f[3], opt(f[4]), f[5] == "1")
                    "K" -> others += listOf(f[1], f[2], f[3])
                }
            } catch (e: Exception) {
                // A line this release does not understand is skipped.
            }
        }
        for ((account, hash, superseded) in others) {
            val pin = pins[account] ?: continue
            pins[account] = pin.copy(pqPubKeyHashes = pin.pqPubKeyHashes + hash, superseded = if (superseded == "1") pin.superseded + hash else pin.superseded)
        }
        pinsFlow.value = pins
        alertsFlow.value = alerts.takeLast(MAX_ALERTS)
        this.leaves = leaves
        return true
    }

    companion object {
        const val MAX_ALERTS = 1024
        private const val FORMAT = "marmot-pq-pins-v1"
    }
}
