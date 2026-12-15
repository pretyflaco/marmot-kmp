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

import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.MarmotProtocolProfile
import com.vitorpamplona.marmot.foundation.authorizationProofs.MarmotAuthorizationProof
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.mls.tree.LeafNodeSource

/**
 * The account identity proofs a current-profile group requires and a leaf carries: `0x8009` (v2),
 * `0x8011` (v3) or both (`account-identity-proof-v3.md`, "Group requirement invariant").
 *
 * MDK's `account_identity_proof.rs` splits the leaf rules in two scopes, and so does this:
 *
 * - [Scope.SHARED]: what every member must decide alike on a Commit, a Welcome or a reopened state
 *   (G4). A `0x8011` entry and its advertisement are opaque here unless the group requires `0x8011`,
 *   because the releases that predate `0x8011` (MDK up to 0.23.0, this library before it) accept such
 *   leaves; refusing them would fork us from those members.
 * - [Scope.LOCAL]: this device creates, selects, pins or relies on the leaf (a KeyPackage it invites,
 *   the leaves it pins). Every proof the leaf carries must be well placed and verify.
 */
object AccountIdentityProofs {
    /** Which of `0x8009` / `0x8011` a group requires or a leaf carries. */
    data class ProofSet(
        val v2: Boolean,
        val v3: Boolean,
    ) {
        val any: Boolean get() = v2 || v3

        fun satisfies(required: ProofSet): Boolean = (!required.v2 || v2) && (!required.v3 || v3)

        companion object {
            val NONE = ProofSet(v2 = false, v3 = false)
            val V2_ONLY = ProofSet(v2 = true, v3 = false)
            val V3_ONLY = ProofSet(v2 = false, v3 = true)
            val BOTH = ProofSet(v2 = true, v3 = true)
        }
    }

    enum class Scope { SHARED, LOCAL }

    /** The proofs the GroupContext [extensions] require through their `app_components` list. */
    fun requiredBy(extensions: List<Extension>): ProofSet = requiredBy(AppDataDictionary.fromExtensionsOrEmpty(extensions))

    fun requiredBy(dictionary: AppDataDictionary): ProofSet {
        val required = ComponentsList.supportedOrRequired(dictionary)
        return ProofSet(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 in required, AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in required)
    }

    /**
     * Why the GroupContext [extensions] are not a valid current-profile context, or null when they are:
     * it requires neither proof (rule 7), or carries a proof component's data, which is leaf-only.
     * `0x8011` data is opaque GroupContext state while the group does not require `0x8011`, as for
     * clients that do not implement it; the Commit that activates `0x8011` must remove it.
     */
    fun groupContextProblem(extensions: List<Extension>): String? {
        val dictionary = AppDataDictionary.fromExtensionsOrEmpty(extensions)
        if (dictionary.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)) return "the GroupContext carries leaf-only 0x8009 data"
        val required = requiredBy(dictionary)
        if (!required.any) return "the GroupContext requires neither 0x8009 nor 0x8011"
        if (required.v3 && dictionary.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)) return "the GroupContext carries leaf-only 0x8011 data"
        if (MarmotProtocolProfile.requiresLegacyProof(extensions)) return "the group mixes the legacy proof 0xf2f1 with 0x8009 or 0x8011"
        return null
    }

    /** What [leaf] carries and whether each verifies, under [scope]. */
    class LeafVerdict(
        /** Null when every rule held. */
        val problem: String?,
        /** The proofs the leaf carries (in [Scope.SHARED] a `0x8011` outside a `0x8011` group counts as absent). */
        val carried: ProofSet,
        /** The `pq_pubkey` of the leaf's `0x8011`, when it carries one in scope and it verified. */
        val pqPubKey: ByteArray?,
    )

    /**
     * MDK's `validate_leaf_account_identity_proof_in_scope` plus its required-proof check: the leaf's
     * BasicCredential names a 32-byte account, no legacy `0xf2f1` beside the components, `0x8011`
     * advertised exactly when its entry is present (rule 2), `0x8009` data only when advertised, at
     * least one proof, a KeyPackage leaf that advertises `0x8009` carries it, every carried proof in
     * scope verifies over this leaf's signature key under [ciphersuite], and [required] is carried.
     */
    fun verdict(
        leaf: LeafNode,
        ciphersuite: MlsCiphersuite,
        required: ProofSet,
        scope: Scope,
    ): LeafVerdict {
        val identity = (leaf.credential as? Credential.Basic)?.identity ?: return LeafVerdict("the leaf has no BasicCredential", ProofSet.NONE, null)
        if (identity.size != MarmotAuthorizationProof.PUBKEY_SIZE) return LeafVerdict("the credential identity is not a 32-byte account key", ProofSet.NONE, null)
        val checksV3 = scope == Scope.LOCAL || required.v3
        val dictionary = AppDataDictionary.fromExtensions(leaf.extensions)
        val v2 = dictionary?.get(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)
        val v3 = if (checksV3) dictionary?.get(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3) else null
        val advertised = dictionary?.let { ComponentsList.supportedOrRequired(it) }.orEmpty()
        val carried = ProofSet(v2 != null, v3 != null)

        fun fail(why: String) = LeafVerdict(why, carried, null)

        if (leaf.extensions.any { it.extensionType == MarmotProtocolProfile.LEGACY_ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE }) {
            return fail("the leaf mixes the legacy proof extension 0xf2f1 with the current profile")
        }
        if (checksV3 && (AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in advertised) != (v3 != null)) {
            return fail("the leaf's 0x8011 advertisement and data entry disagree")
        }
        if (v2 != null && AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 !in advertised) return fail("the leaf does not advertise 0x8009")
        if (v2 == null && v3 == null) return fail("the leaf carries no account identity proof (0x8009 or 0x8011)")
        // A tree leaf whose source is a KeyPackage need not be one (a ReInit creator's first leaf), so
        // shared validation does not infer it from the source, as MDK no longer does (mdk#4295); an
        // actual KeyPackage meets [keyPackageProblem] instead.
        if (scope == Scope.LOCAL && AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 in advertised && v2 == null && leaf.leafNodeSource == LeafNodeSource.KEY_PACKAGE) {
            return fail("the KeyPackage advertises 0x8009 without carrying it")
        }
        if (v2 != null) {
            val result = AccountIdentityProofV2.validate(v2, identity, leaf.signatureKey, ciphersuite)
            if (result != AccountIdentityProofV2.Result.VALID) return fail("the leaf's account identity proof is $result")
        }
        var pqPubKey: ByteArray? = null
        if (v3 != null) {
            val result = AccountIdentityProofV3.validate(v3, identity, leaf.signatureKey, ciphersuite)
            if (result != AccountIdentityProofV3.Result.VALID) return fail("the leaf's account identity proof v3 is $result (${result.errorCode})")
            pqPubKey = AccountIdentityProofV3.pqPubKeyOf(v3)
        }
        if (required.v3 && v3 == null) return fail("the leaf lacks the required 0x8011 account identity proof")
        if (required.v2 && v2 == null) return fail("the leaf lacks the required 0x8009 account identity proof")
        return LeafVerdict(null, carried, pqPubKey)
    }

    /**
     * Why [leaf], the leaf of an actual KeyPackage, may not be added or invited: [verdict] under
     * [required], plus `account-identity-proof-v2.md`, "Negotiation and presence" (marmot#564,
     * mdk#4295): every current-profile KeyPackage advertises `0x8009` and carries a valid v2 proof,
     * even for a group that requires only `0x8011`. Null when it may.
     */
    fun keyPackageProblem(
        leaf: LeafNode,
        ciphersuite: MlsCiphersuite,
        required: ProofSet,
        scope: Scope = Scope.SHARED,
    ): String? {
        val dictionary = AppDataDictionary.fromExtensions(leaf.extensions)
        val advertised = dictionary?.let { ComponentsList.supportedOrRequired(it) }.orEmpty()
        if (AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 !in advertised) return "the KeyPackage does not advertise the v2 account proof 0x8009"
        if (dictionary?.get(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2) == null) return "the KeyPackage carries no v2 account proof 0x8009"
        return verdict(leaf, ciphersuite, required.copy(v2 = true), scope).problem
    }

    /** [verdict]'s problem alone. */
    fun leafProblem(
        leaf: LeafNode,
        ciphersuite: MlsCiphersuite,
        required: ProofSet,
        scope: Scope = Scope.SHARED,
    ): String? = verdict(leaf, ciphersuite, required, scope).problem

    /**
     * The verified `0x8011` key of [leaf] for local trust, or null when it carries none or one that
     * does not verify (a malformed proof counts as absent for pinning, and is refused elsewhere).
     */
    fun verifiedPqPubKey(
        leaf: LeafNode,
        ciphersuite: MlsCiphersuite,
    ): ByteArray? {
        val v = verdict(leaf, ciphersuite, ProofSet.NONE, Scope.LOCAL)
        return if (v.problem == null) v.pqPubKey else null
    }

    /** Whether [leaf] advertises and carries a `0x8011` that verifies (`app_component_support_blockers`). */
    fun carriesValidV3(
        leaf: LeafNode,
        ciphersuite: MlsCiphersuite,
    ): Boolean = verifiedPqPubKey(leaf, ciphersuite) != null
}
