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
package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.crypto.curve25519.Ed25519KeyPair
import com.vitorpamplona.crypto.mldsa.MlDsaKeyPair
import com.vitorpamplona.crypto.xwing.XWingKeyPair
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV2
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofV3
import com.vitorpamplona.marmot.appComponents.agentTextStream.AgentTextStreamQuicPolicyV1
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip01Groups.MlsSignatureScheme
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.crypto.SignatureKeyPair
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner

/**
 * Builds current-profile Marmot leaves, KeyPackages and groups.
 *
 * ## Why this exists as a factory
 *
 * A current-profile leaf must carry `marmot.member.account-identity-proof.v2`
 * over its OWN MLS signature key, and only the account key can produce that
 * proof — through a signer that may be a remote bunker or an external app. MLS
 * leaf construction is synchronous and normally generates its signature keypair
 * internally, so the proof cannot be added afterwards by code that only sees a
 * finished leaf.
 *
 * The order is therefore fixed: generate the leaf keypair, ask the account
 * signer to authorize its public half, then build the leaf around both. Every
 * function here follows it.
 */
object CurrentProfileGroupFactory {
    /**
     * The component ids this client supports, advertised in every leaf.
     *
     * `0x0001` is in the list because a client advertising `app_data_dictionary`
     * must understand and advertise `app_components` itself.
     *
     * This list is what decides which groups will accept us. A group states the
     * components it REQUIRES, and a leaf that does not advertise every one of
     * them is refused — so a component we implement but forget to list here is
     * invisible, and one we list but do not implement is a lie that surfaces
     * later as a group we cannot actually participate in. Add an id here only
     * when the component is implemented.
     */
    val SUPPORTED_COMPONENTS: List<Int> =
        listOf(
            ComponentsList.APP_COMPONENTS_ID,
            AppComponentIds.GROUP_PROFILE_V1,
            AppComponentIds.GROUP_BLOSSOM_IMAGE_V1,
            AppComponentIds.GROUP_AVATAR_URL_V1,
            AppComponentIds.ADMIN_POLICY_V1,
            AppComponentIds.NOSTR_ROUTING_V1,
            AppComponentIds.MESSAGE_RETENTION_V1,
            AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2,
            AppComponentIds.GROUP_ENCRYPTED_MEDIA_V2,
            AppComponentIds.GROUP_LIFECYCLE_V1,
            // `0x800d` account-devices: enforced by `MarmotGroupPolicy` through
            // `AccountDevicesV1` (same-account commits, the support invariant,
            // the 20-leaf limit, no data, never un-required). MDK refuses to
            // invite a KeyPackage without it into a group that requires it, and
            // every group its users create requires it when they all support it.
            AppComponentIds.ACCOUNT_DEVICES_V1,
            // `0x8006`, the retired agent text stream: a SUPPORT claim, not a
            // running service. New groups never include it, but every group
            // created before its retirement requires it (with the `receive`
            // role, `MarmotCapabilities.currentProfileLeaf`) and refuses an
            // invitee whose KeyPackage omits it, so support stays advertised
            // ("What clients keep doing"). It needs no QUIC code: it is the
            // validation in `AgentTextStreamQuicPolicyV1` and `MarmotGroupPolicy`.
            AppComponentIds.AGENT_TEXT_STREAM_QUIC_V1,
            // `0x8014` post-quantum Welcome wrap key: this client seals and opens kind 442
            // (`MarmotPqWelcomeV1`) and reads group relays from GroupInfo `0x8004`, the two
            // preconditions for listing it. A KeyPackage lists it only with its entry (see
            // [createKeyPackage]); in a group leaf it is a support claim and never required.
            AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1,
        )

    /**
     * [SUPPORTED_COMPONENTS] plus the device-group components, `0x800e` (device roster) and `0x800f`
     * (device tag). NOT advertised by default: a device that advertises `0x800e` can be linked into a
     * device group and must then run the device-group flows, so a client opts in by passing this list
     * where it creates KeyPackages and leaves, once it does (`plans/2026-11-21-device-groups.md`).
     */
    val DEVICE_GROUP_SUPPORTED_COMPONENTS: List<Int> = SUPPORTED_COMPONENTS + listOf(AppComponentIds.DEVICE_ROSTER_V1, AppComponentIds.DEVICE_TAG_V1)

    /** A leaf keypair of [ciphersuite]'s signature scheme plus the account proof authorizing it. */
    class LeafIdentity(
        val keyPair: SignatureKeyPair,
        val leafExtensions: List<Extension>,
        val ciphersuite: MlsCiphersuite,
    ) {
        constructor(signatureKeyPair: Ed25519KeyPair, leafExtensions: List<Extension>) :
            this(SignatureKeyPair(signatureKeyPair.privateKey, signatureKeyPair.publicKey), leafExtensions, MlsCiphersuite.DEFAULT)

        /** [keyPair] as an Ed25519 pair, for a leaf of an Ed25519 suite such as `0x0001`. */
        val signatureKeyPair: Ed25519KeyPair
            get() {
                check(ciphersuite.signatureScheme == MlsSignatureScheme.ED25519) { "a ${ciphersuite.code} leaf key is not Ed25519" }
                return Ed25519KeyPair(keyPair.privateKey, keyPair.publicKey)
            }
    }

    /**
     * The ciphersuites a leaf of [ciphersuite] lists in `capabilities.ciphersuites`: every suite the
     * device supports ([supported], `foundation/mls-protocol.md` "Capability advertisement"), and
     * always [ciphersuite] itself. `[0x0001]` for a device that runs only `0x0001`.
     */
    fun advertisedCiphersuites(
        ciphersuite: MlsCiphersuite,
        supported: Collection<Int>,
    ): List<Int> = (listOf(MlsCiphersuite.DEFAULT.id, ciphersuite.id) + supported).distinct().filter { it == ciphersuite.id || it == MlsCiphersuite.DEFAULT.id || MlsCipherSuite.forIdOrNull(it) != null }

    private fun MlsCiphersuite.engineOrThrow(): MlsCipherSuite = engine ?: throw IllegalArgumentException("ciphersuite $code is not one Marmot runs")

    /**
     * Generate a leaf signature keypair and have [signer] authorize it.
     *
     * The returned leaf dictionary carries the supported-component list, an
     * explicit EMPTY `safe_aad` list (understood, nothing contributed — required
     * of anyone advertising `app_data_dictionary`), and the 104-byte proof.
     */
    suspend fun newLeafIdentity(
        signer: NostrSigner,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
        supportedComponents: List<Int> = SUPPORTED_COMPONENTS,
    ): LeafIdentity = newLeafIdentity(signer, ciphersuite, supportedComponents) { emptyList() }

    /**
     * [newLeafIdentity] with more leaf dictionary entries, built from the new leaf's signature key:
     * a linked device's `0x800f` device tag, which is bound to that key.
     */
    suspend fun newLeafIdentity(
        signer: NostrSigner,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): LeafIdentity = newLeafIdentity(signer, ciphersuite, supportedComponents, null, leafComponents)

    /**
     * [newLeafIdentity] that also carries the hybrid post-quantum account proof `0x8011` under
     * [pqIdentity], the account's ML-DSA-44 keypair (`account-identity-proof-v3.md`, "Coexistence"):
     * the leaf carries and advertises both `0x8009` and `0x8011`. Without a keypair the leaf neither
     * carries nor advertises `0x8011`, whatever [supportedComponents] says: rule 2 ties the
     * advertisement to the entry.
     */
    suspend fun newLeafIdentity(
        signer: NostrSigner,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        pqIdentity: MlDsaKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): LeafIdentity {
        val keyPair = ciphersuite.engineOrThrow().generateSignatureKeyPair()
        val proof = AccountIdentityProofV2.create(signer, ciphersuite, keyPair.publicKey)
        val proofV3 = pqIdentity?.let { AccountIdentityProofV3.create(signer, it, ciphersuite, keyPair.publicKey) }

        val dictionary =
            AppDataDictionary(
                listOfNotNull(
                    ComponentData(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(withPqAdvertisement(supportedComponents, proofV3 != null))),
                    ComponentData(ComponentsList.SAFE_AAD_ID, ComponentsList.encode(emptyList())),
                    ComponentData(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2, proof.encode()),
                    proofV3?.let { ComponentData(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3, it.encode()) },
                ) + leafComponents(keyPair.publicKey),
            )
        return LeafIdentity(keyPair, listOf(dictionary.toExtension()), ciphersuite)
    }

    /** [components] advertising `0x8011` exactly when the leaf [carriesV3] (rule 2). */
    fun withPqAdvertisement(
        components: List<Int>,
        carriesV3: Boolean,
    ): List<Int> =
        if (carriesV3) {
            if (AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in components) components else components + AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3
        } else {
            components - AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3
        }

    /**
     * Publish-ready current-profile KeyPackage for [signer]'s account.
     *
     * [lastResort] adds the empty-data `last_resort_key_package` component to
     * the KEYPACKAGE-level dictionary — a separate dictionary from the embedded
     * LeafNode's, and a component rather than the extension type the MIP-era
     * profile used.
     */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean = true,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
        /** The component ids the KeyPackage's leaf advertises; an older release advertised fewer. */
        supportedComponents: List<Int> = SUPPORTED_COMPONENTS,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents) { emptyList() }

    /** [createKeyPackage] whose leaf also carries [leafComponents] of its signature key (a device tag). */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents, joinsFromTreeReference = false, leafComponents)

    /**
     * [createKeyPackage] that also lists the `0xf2e1` ratchet-tree-reference marker when
     * [joinsFromTreeReference]: only a client that can fetch and open a referenced tree may say so.
     */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        joinsFromTreeReference: Boolean,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents, joinsFromTreeReference, null, emptyList(), null, leafComponents)

    /**
     * [createKeyPackage] carrying [welcomeWrapKey]'s public half as its `0x8014` entry
     * (`nostr-welcome-wrap-key-v1.md`): inviters then seal its Welcome as kind 442. The caller
     * keeps the private half, scoped to this KeyPackage alone. Without a key the KeyPackage
     * carries no entry and its leaf does not list `0x8014`, whatever [supportedComponents] says:
     * a leaf that lists it without the entry is one every inviter must reject. Private (kind 460)
     * KeyPackages never pass one.
     */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        joinsFromTreeReference: Boolean,
        welcomeWrapKey: XWingKeyPair?,
        /** The other ciphersuites the device supports, listed in the leaf's capabilities. */
        supportedCiphersuites: Collection<Int> = emptyList(),
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents, joinsFromTreeReference, welcomeWrapKey, supportedCiphersuites, null, leafComponents)

    /**
     * [createKeyPackage] whose leaf also carries the `0x8011` hybrid post-quantum account proof
     * under [pqIdentity], listing only [ciphersuite] (and `0x0001`) in its capabilities.
     */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        joinsFromTreeReference: Boolean,
        welcomeWrapKey: XWingKeyPair?,
        pqIdentity: MlDsaKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents, joinsFromTreeReference, welcomeWrapKey, emptyList(), pqIdentity, leafComponents)

    /**
     * [createKeyPackage] listing [supportedCiphersuites] in its leaf's capabilities, whose leaf also
     * carries the `0x8011` hybrid post-quantum account proof under [pqIdentity] (see the
     * [newLeafIdentity] overload that takes one). Every suite's KeyPackage carries it, the secondary
     * slots' included: the proof binds the leaf key under that KeyPackage's own suite.
     */
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        joinsFromTreeReference: Boolean,
        welcomeWrapKey: XWingKeyPair?,
        supportedCiphersuites: Collection<Int>,
        pqIdentity: MlDsaKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle {
        val identity = signer.pubKey.hexToByteArray()
        val leafSupported =
            if (welcomeWrapKey == null) {
                supportedComponents - AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1
            } else if (AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 in supportedComponents) {
                supportedComponents
            } else {
                supportedComponents + AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1
            }
        val leaf = newLeafIdentity(signer, ciphersuite, leafSupported, pqIdentity, leafComponents)

        val keyPackageComponents =
            buildList {
                if (lastResort) add(ComponentData(AppComponentIds.LAST_RESORT_KEY_PACKAGE, ByteArray(0)))
                if (welcomeWrapKey != null) add(NostrWelcomeWrapKeyV1.of(welcomeWrapKey).toComponent())
            }
        val keyPackageExtensions = if (keyPackageComponents.isEmpty()) emptyList() else listOf(AppDataDictionary(keyPackageComponents).toExtension())

        // Under Marmot's policy, so the KeyPackage carries no GREASE values
        // (see MarmotGroupPolicy.greaseCapabilities).
        return MlsGroup.createKeyPackage(
            identity = identity,
            cipherSuite = ciphersuite.engineOrThrow(),
            policy = MarmotGroupPolicy,
            leafSignatureKeyPair = leaf.keyPair,
            leafExtensions = leaf.leafExtensions,
            capabilities = MarmotCapabilities.currentProfileKeyPackageLeaf(joinsFromTreeReference, advertisedCiphersuites(ciphersuite, supportedCiphersuites)),
            keyPackageExtensions = keyPackageExtensions,
        )
    }

    /** The signature before [createKeyPackage] took the supported ciphersuites, kept so code compiled against it still links. */
    @Deprecated("Use the overload with supportedCiphersuites. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        joinsFromTreeReference: Boolean,
        welcomeWrapKey: XWingKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, supportedComponents, joinsFromTreeReference, welcomeWrapKey, emptyList(), null, leafComponents)

    /** The signature before [createGroup] took the supported ciphersuites, kept so code compiled against it still links. */
    @Deprecated("Use the overload with supportedCiphersuites. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1?,
        additionalAdmins: List<ByteArray>,
        retention: MessageRetentionV1?,
        encryptedMedia: EncryptedMediaPolicyV2?,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): MlsGroup = createGroup(signer, nostrGroupId, relays, profile, additionalAdmins, retention, encryptedMedia, ciphersuite, supportedComponents, emptyList(), null, leafComponents)

    /** The 2.x signature, kept so code compiled against it still links. */
    @Deprecated("Use the overload with supportedComponents. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    suspend fun createKeyPackage(
        signer: NostrSigner,
        lastResort: Boolean = true,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): KeyPackageBundle = createKeyPackage(signer, lastResort, ciphersuite, SUPPORTED_COMPONENTS)

    /** The 2.x signature, kept so code compiled against it still links. */
    @Deprecated("Use the overload with supportedComponents. Removed in 3.0.0.", level = DeprecationLevel.HIDDEN)
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1? = null,
        additionalAdmins: List<ByteArray> = emptyList(),
        retention: MessageRetentionV1? = null,
        encryptedMedia: EncryptedMediaPolicyV2? = null,
        // Retired: never put into a new group ("Retirement"), so it is ignored.
        @Suppress("UNUSED_PARAMETER") agentTextStream: AgentTextStreamQuicPolicyV1? = null,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
    ): MlsGroup = createGroup(signer, nostrGroupId, relays, profile, additionalAdmins, retention, encryptedMedia, ciphersuite, SUPPORTED_COMPONENTS)

    /**
     * Create a current-profile group with [signer]'s account as its sole
     * initial admin.
     *
     * Epoch 0 carries `required_capabilities` of extension `0x0006` and
     * proposal `0x0008`, and a GroupContext dictionary with the required
     * component list plus admin policy, routing, and the rest of the initial
     * state. The creator's leaf carries its own dictionary with the identity
     * proof. It never carries the retired agent text stream component
     * `0x8006` (`protocol-core/group-setup.md`).
     */
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1? = null,
        additionalAdmins: List<ByteArray> = emptyList(),
        retention: MessageRetentionV1? = null,
        /**
         * The media policy (`0x800b`), off by default.
         *
         * The component is "required for new app groups under a media-capable
         * application profile", but that is application-profile policy rather
         * than something epoch 0 has to carry — and the reference
         * implementation's own epoch-0 GroupContext does not carry it. Putting
         * it there unasked would make our group context differ from the
         * reference's for the same inputs AND would require every joiner to
         * advertise `0x800b` before it could be added. A group that wants a
         * media policy commits one, which is also how it gets changed later.
         */
        encryptedMedia: EncryptedMediaPolicyV2? = null,
        ciphersuite: MlsCiphersuite = MlsCiphersuite.DEFAULT,
        /** The component ids the creator's leaf advertises. */
        supportedComponents: List<Int> = SUPPORTED_COMPONENTS,
    ): MlsGroup = createGroup(signer, nostrGroupId, relays, profile, additionalAdmins, retention, encryptedMedia, ciphersuite, supportedComponents) { emptyList() }

    /** [createGroup] whose creator leaf also carries [leafComponents] of its signature key (a device tag). */
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1?,
        additionalAdmins: List<ByteArray>,
        retention: MessageRetentionV1?,
        encryptedMedia: EncryptedMediaPolicyV2?,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        /** The other ciphersuites the device supports, listed in the creator leaf's capabilities. */
        supportedCiphersuites: Collection<Int> = emptyList(),
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): MlsGroup = createGroup(signer, nostrGroupId, relays, profile, additionalAdmins, retention, encryptedMedia, ciphersuite, supportedComponents, supportedCiphersuites, null, leafComponents)

    /** [createGroup] whose creator leaf carries the `0x8011` proof under [pqIdentity], listing only [ciphersuite] (and `0x0001`). */
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1?,
        additionalAdmins: List<ByteArray>,
        retention: MessageRetentionV1?,
        encryptedMedia: EncryptedMediaPolicyV2?,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        pqIdentity: MlDsaKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): MlsGroup = createGroup(signer, nostrGroupId, relays, profile, additionalAdmins, retention, encryptedMedia, ciphersuite, supportedComponents, emptyList(), pqIdentity, leafComponents)

    /**
     * [createGroup] whose creator leaf lists [supportedCiphersuites] and carries the `0x8011` proof
     * under [pqIdentity]. Epoch 0 still requires `{0x8009}`: `0x8011` becomes required at the
     * founding Add once every invitee carries a valid proof (`account-identity-proof-v3.md`, "New
     * group selection"), or later by an admin.
     */
    suspend fun createGroup(
        signer: NostrSigner,
        nostrGroupId: ByteArray,
        relays: List<String>,
        profile: GroupProfileV1?,
        additionalAdmins: List<ByteArray>,
        retention: MessageRetentionV1?,
        encryptedMedia: EncryptedMediaPolicyV2?,
        ciphersuite: MlsCiphersuite,
        supportedComponents: List<Int>,
        supportedCiphersuites: Collection<Int>,
        pqIdentity: MlDsaKeyPair?,
        leafComponents: (signatureKey: ByteArray) -> List<ComponentData>,
    ): MlsGroup {
        val identity = signer.pubKey.hexToByteArray()
        val leaf = newLeafIdentity(signer, ciphersuite, supportedComponents, pqIdentity, leafComponents)

        val dictionary =
            MarmotGroupState.buildDictionary(
                adminPolicy = AdminPolicyV1.of(listOf(identity) + additionalAdmins),
                routing = NostrRoutingV1.of(nostrGroupId, relays),
                profile = profile,
                retention = retention,
                encryptedMedia = encryptedMedia,
                lifecycle = GroupLifecycleV1.ACTIVE,
            )

        return MlsGroup.create(
            identity = identity,
            signingKey = leaf.keyPair.privateKey,
            initialExtensions = listOf(dictionary.toExtension()),
            leafExtensions = leaf.leafExtensions,
            // The current profile shares Marmot's authorization rules but
            // advertises a different capability set, so both are named here.
            policy = MarmotGroupPolicy,
            capabilities = MarmotCapabilities.currentProfileLeaf(advertisedCiphersuites(ciphersuite, supportedCiphersuites)),
            requiredCapabilities = MarmotCapabilities.currentProfileRequired(),
            cipherSuite = ciphersuite.engineOrThrow(),
        )
    }
}
