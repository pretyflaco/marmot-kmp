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
 * "Post-quantum key pinning"), as MDK's `peer_pq_keys` does it.
 *
 * A pin maps a peer account to SHA-256 of the `pq_pubkey` its first verified `0x8011` carried,
 * whether this device saw it in a KeyPackage it invited or in a group leaf. Afterwards:
 *
 * - a KeyPackage of that account with another key, or with none, is refused until the user confirms
 *   ([checkKeyPackage], source [AlertSource.KEY_PACKAGE]);
 * - a Welcome whose tree holds a leaf of that account with another key is held, not joined
 *   ([welcomeConflicts], source [AlertSource.WELCOME]);
 * - a Commit that leaves such a leaf, or takes `0x8011` off a leaf that carried it, still applies
 *   (every member must agree on the epoch), and raises an alert ([scanGroup], source
 *   [AlertSource.COMMIT]).
 *
 * [confirm] re-pins an account to the key it now shows; [dismiss] drops an alert and keeps the pin.
 * The own account is never pinned. Alerts are capped at [MAX_ALERTS], oldest dropped first.
 */
class PeerPqKeyPins(
    private val store: PeerPqKeyPinStore?,
    private val ownAccount: HexKey,
) {
    class Pin(
        val account: HexKey,
        val pqPubKeyHash: HexKey,
        val pinnedAt: Long,
        /** True when the user confirmed this key after a change, false for a first-use pin. */
        val confirmed: Boolean,
    )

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
                    unavailable = "The post-quantum key pins could not be read: ${e.message}"
                    return@withLock
                }
            unavailable = null
            if (bytes != null) decode(bytes.decodeToString())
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
     * verified `0x8011`). First contact pins the key and returns null; a match returns null; a
     * conflict raises a [AlertSource.KEY_PACKAGE] alert and returns it, and the caller refuses.
     */
    suspend fun checkKeyPackage(
        account: HexKey,
        observedHash: HexKey?,
        now: Long = TimeUtils.now(),
    ): Alert? =
        mutex.withLock {
            requireAvailable()
            if (account == ownAccount) return@withLock null
            val pin = pinsFlow.value[account]
            when {
                pin == null && observedHash == null -> {
                    null
                }

                pin == null -> {
                    pinUnlocked(account, observedHash!!, now, confirmed = false)
                    persistUnlocked()
                    null
                }

                pin.pqPubKeyHash == observedHash -> {
                    null
                }

                else -> {
                    val kind = if (observedHash == null) AlertKind.DOWNGRADE else AlertKind.KEY_CHANGED
                    val alert = Alert(account, kind, AlertSource.KEY_PACKAGE, null, pin.pqPubKeyHash, observedHash, now)
                    raiseUnlocked(alert)
                    persistUnlocked()
                    alert
                }
            }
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
                if (leaf.pqPubKeyHash == null || leaf.pqPubKeyHash == pin.pqPubKeyHash) return@mapNotNull null
                Alert(leaf.account, AlertKind.KEY_CHANGED, AlertSource.WELCOME, groupId, pin.pqPubKeyHash, leaf.pqPubKeyHash, now)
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
            val raised = ArrayList<Alert>()
            val next = HashMap<Int, LeafState>()
            for (leaf in leaves) {
                val before = previous?.get(leaf.leafIndex)?.takeIf { it.account == leaf.account }
                next[leaf.leafIndex] = LeafState(leaf.account, leaf.pqPubKeyHash, (before?.carried == true) || leaf.pqPubKeyHash != null)
                if (leaf.account == ownAccount) continue
                val pin = pinsFlow.value[leaf.account]
                if (leaf.pqPubKeyHash != null) {
                    if (pin == null) {
                        pinUnlocked(leaf.account, leaf.pqPubKeyHash, now, confirmed = false)
                    } else if (pin.pqPubKeyHash != leaf.pqPubKeyHash) {
                        raised += Alert(leaf.account, AlertKind.KEY_CHANGED, source, groupId, pin.pqPubKeyHash, leaf.pqPubKeyHash, now)
                    }
                } else if (raiseDowngrades && previous != null && before?.carried == true) {
                    raised += Alert(leaf.account, AlertKind.DOWNGRADE, source, groupId, pin?.pqPubKeyHash, null, now)
                }
            }
            this.leaves = this.leaves + (groupId to next)
            val fresh = raised.filter { r -> alertsFlow.value.none { it.key == r.key } }
            fresh.forEach { raiseUnlocked(it) }
            persistUnlocked()
            fresh
        }

    /**
     * The user confirmed that [account]'s key is now [observedHash] (null clears the pin). Its alerts
     * for that key go away; leaves of the account elsewhere that show yet another key raise new ones.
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
            pinUnlocked(account, observedHash, now, confirmed = true)
        }
        alertsFlow.value = alertsFlow.value.filterNot { it.account == account && (it.observedHash == observedHash || it.kind == AlertKind.DOWNGRADE) }
        if (observedHash != null) {
            for ((groupId, byLeaf) in leaves) {
                for (leaf in byLeaf.values) {
                    if (leaf.account != account || leaf.pqPubKeyHash == null || leaf.pqPubKeyHash == observedHash) continue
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

    private fun pinUnlocked(
        account: HexKey,
        hash: HexKey,
        now: Long,
        confirmed: Boolean,
    ) {
        pinsFlow.value = pinsFlow.value + (account to Pin(account, hash, now, confirmed))
    }

    private fun raiseUnlocked(alert: Alert) {
        Log.w("PeerPqKeyPins") { "pq key alert ${alert.kind} from ${alert.source} for ${alert.account} in ${alert.groupId}" }
        val kept = alertsFlow.value.filterNot { it.key == alert.key } + alert
        alertsFlow.value = if (kept.size > MAX_ALERTS) kept.takeLast(MAX_ALERTS) else kept
    }

    private suspend fun persistUnlocked() {
        val store = store ?: return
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

    private fun decode(text: String) {
        val lines = text.split('\n')
        if (lines.firstOrNull() != FORMAT) return
        val pins = HashMap<HexKey, Pin>()
        val alerts = ArrayList<Alert>()
        val leaves = HashMap<HexKey, HashMap<Int, LeafState>>()

        fun opt(s: String) = if (s == "-") null else s
        for (line in lines.drop(1)) {
            val f = line.split('\t')
            try {
                when (f.firstOrNull()) {
                    "P" -> pins[f[1]] = Pin(f[1], f[2], f[3].toLong(), f[4] == "1")
                    "A" -> alerts += Alert(f[1], AlertKind.valueOf(f[2]), AlertSource.valueOf(f[3]), opt(f[4]), opt(f[5]), opt(f[6]), f[7].toLong())
                    "L" -> leaves.getOrPut(f[1]) { HashMap() }[f[2].toInt()] = LeafState(f[3], opt(f[4]), f[5] == "1")
                }
            } catch (e: Exception) {
                // A line this release does not understand is skipped.
            }
        }
        pinsFlow.value = pins
        alertsFlow.value = alerts.takeLast(MAX_ALERTS)
        this.leaves = leaves
    }

    companion object {
        const val MAX_ALERTS = 1024
        private const val FORMAT = "marmot-pq-pins-v1"
    }
}
