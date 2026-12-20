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
package com.vitorpamplona.marmot.features.ratchetTreeReference

import com.vitorpamplona.mls.DelicateMlsApi
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.EncryptedGroupSecrets
import com.vitorpamplona.mls.messages.GroupInfo
import com.vitorpamplona.mls.messages.GroupSecrets
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.messages.Welcome
import com.vitorpamplona.mls.schedule.KeySchedule

/**
 * What a non-consuming look at a Welcome shows (`features/ratchet-tree-reference.md`, "Fetching and
 * verification"): the joiner decrypts its `EncryptedGroupSecrets` and the `GroupInfo` with its KeyPackage's
 * `init_key`, without touching any KeyPackage state, and learns enough to decide whether to fetch a tree.
 */
class InspectedWelcome(
    /** The MLS group id the GroupInfo names. */
    val mlsGroupId: ByteArray,
    /** Whether the GroupInfo carries the `ratchet_tree` extension (the inline source). */
    val hasInlineTree: Boolean,
    /** How many `EncryptedGroupSecrets` entries the Welcome carries; a reference delivery carries one. */
    val secretsCount: Int,
    /** `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` at the epoch the Welcome joins. Never log it. */
    val treeKey: ByteArray,
)

object WelcomeInspection {
    /** RFC 9420 §13.3: extension type 0x0002 is `ratchet_tree`. */
    const val RATCHET_TREE_EXTENSION_TYPE = 0x0002

    /**
     * Inspect [welcomeBytes] (an `MLSMessage` of wire format `mls_welcome`) with [bundle], the KeyPackage it
     * is addressed to. Supports Welcomes that fold in no PSK, which is every Welcome but a ReInit's.
     *
     * @throws IllegalArgumentException when the Welcome does not parse, names no secrets for [bundle], or
     *   does not decrypt.
     *
     * Opts in to [DelicateMlsApi]: RFC 9420 §8's welcome_secret takes the suite's raw Extract and the GroupInfo its raw AEAD.
     */
    @OptIn(DelicateMlsApi::class)
    fun inspect(
        welcomeBytes: ByteArray,
        bundle: KeyPackageBundle,
    ): InspectedWelcome {
        val message = MlsMessage.decodeTls(TlsReader(welcomeBytes))
        require(message.wireFormat == WireFormat.WELCOME) { "Expected a Welcome" }
        val welcome = Welcome.decodeTls(TlsReader(message.payload))
        require(welcome.cipherSuite == bundle.keyPackage.cipherSuite) { "The Welcome's ciphersuite is not the KeyPackage's" }
        val suite = MlsCipherSuite.forId(welcome.cipherSuite)
        val ref = bundle.keyPackage.reference()
        val mine =
            requireNotNull(welcome.secrets.find { it.newMember.contentEquals(ref) }) {
                "The Welcome holds no secrets for this KeyPackage"
            }
        val groupSecretsBytes =
            suite.decryptWithLabel(
                bundle.initPrivateKey,
                "Welcome",
                welcome.encryptedGroupInfo,
                mine.encryptedGroupSecrets.kemOutput,
                mine.encryptedGroupSecrets.ciphertext,
            )
        val groupSecrets = GroupSecrets.decodeTls(TlsReader(groupSecretsBytes))
        require(groupSecrets.psks.isEmpty()) { "A Welcome that folds in a PSK is not inspected here" }
        val pskSecret = KeySchedule.pskSecret(emptyList(), suite)
        // RFC 9420 §8: member_secret = Extract(joiner_secret, psk_secret); welcome_secret = DeriveSecret(., "welcome").
        val memberSecret = suite.hkdfExtract(groupSecrets.joinerSecret, pskSecret)
        val welcomeSecret = suite.deriveSecret(memberSecret, "welcome")
        val welcomeKey = suite.expandWithLabel(welcomeSecret, "key", ByteArray(0), suite.aeadKeyLength)
        val welcomeNonce = suite.expandWithLabel(welcomeSecret, "nonce", ByteArray(0), suite.aeadNonceLength)
        val groupInfoBytes = suite.aeadDecrypt(welcomeKey, welcomeNonce, ByteArray(0), welcome.encryptedGroupInfo)
        val groupInfo = GroupInfo.decodeTls(TlsReader(groupInfoBytes))
        val context = TlsWriter()
        groupInfo.groupContext.encodeTls(context)
        val epochSecrets = KeySchedule(context.toByteArray(), suite).fromJoinerSecret(groupSecrets.joinerSecret, pskSecret)
        val treeKey = RatchetTreeBlob.treeKeyFromExporterSecret(epochSecrets.exporterSecret, suite)
        memberSecret.fill(0)
        welcomeKey.fill(0)
        groupSecretsBytes.fill(0)
        return InspectedWelcome(
            mlsGroupId = groupInfo.groupContext.groupId,
            hasInlineTree = groupInfo.extensions.any { it.extensionType == RATCHET_TREE_EXTENSION_TYPE },
            secretsCount = welcome.secrets.size,
            treeKey = treeKey,
        )
    }

    /**
     * One Welcome per added KeyPackage, each holding only that KeyPackage's `EncryptedGroupSecrets`: a
     * delivery that uses a reference MUST carry its own entry alone (`protocol-core/joining.md`). The
     * encrypted GroupInfo is shared, so every split Welcome joins the same epoch.
     *
     * @return the split Welcome bytes (`MLSMessage` framed) keyed by KeyPackageRef, in the Welcome's order.
     */
    fun splitPerRecipient(welcomeBytes: ByteArray): List<Pair<ByteArray, ByteArray>> {
        val message = MlsMessage.decodeTls(TlsReader(welcomeBytes))
        require(message.wireFormat == WireFormat.WELCOME) { "Expected a Welcome" }
        val welcome = Welcome.decodeTls(TlsReader(message.payload))
        return welcome.secrets.map { entry -> entry.newMember to frameSingle(welcome, entry) }
    }

    /**
     * [splitPerRecipient]'s Welcome for [keyPackageRef] alone, or null when the Welcome holds no
     * secrets for it. One invitee's wrap encodes only its own Welcome, so wrapping each of N invitees
     * copies the shared GroupInfo (which may carry a 1 MiB tree) once each, not N times each; a
     * Welcome that already holds only that entry is returned as it is.
     */
    fun extractFor(
        welcomeBytes: ByteArray,
        keyPackageRef: ByteArray,
    ): ByteArray? {
        val message = MlsMessage.decodeTls(TlsReader(welcomeBytes))
        require(message.wireFormat == WireFormat.WELCOME) { "Expected a Welcome" }
        val welcome = Welcome.decodeTls(TlsReader(message.payload))
        val entry = welcome.secrets.firstOrNull { it.newMember.contentEquals(keyPackageRef) } ?: return null
        return if (welcome.secrets.size == 1) welcomeBytes else frameSingle(welcome, entry)
    }

    private fun frameSingle(
        welcome: Welcome,
        entry: EncryptedGroupSecrets,
    ): ByteArray {
        val single = Welcome(welcome.cipherSuite, listOf(entry), welcome.encryptedGroupInfo)
        val payload = TlsWriter()
        single.encodeTls(payload)
        val framed = TlsWriter()
        MlsMessage(MlsMessage.MLS_VERSION_10, WireFormat.WELCOME, payload.toByteArray()).encodeTls(framed)
        return framed.toByteArray()
    }
}
