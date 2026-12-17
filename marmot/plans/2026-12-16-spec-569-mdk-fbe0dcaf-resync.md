# Marmot spec #563/#564/#569 + MDK master `fbe0dcaf` review (2026-12-16)

What changed upstream since the 2026-12-15 sync (spec `f9198ea`, MDK master `020739fe`, the
Amethyst harness pin), and what this library does about it.

## Baselines and heads

| Thing | Baseline | Head reviewed |
|---|---|---|
| Spec `marmot-protocol/marmot` | `f9198ea` (contains #563 `ff51531` and #564 `b6a0741`) | `cc95543`, #569 |
| MDK `marmot-protocol/mdk` | master `020739fe` (2026-12-15) | master `fbe0dcaf` (2026-12-16), 31 commits |

## Spec

| Change | Status here |
|---|---|
| #563 app-component receiver rules | **Done** (`appComponents/ComponentReceiverRules.kt`, called from `MarmotGroupPolicy` and the KeyPackage checks): an admin's AppDataUpdate replaces an entry whole and a Remove of an absent entry is refused; one operation per component id per Commit; `0x0001` is never removed, a Remove of a component the result still requires is refused, except the activation clean-up of a component that keeps no GroupContext state (`0x800d`, `0x8011`); a GroupContextExtensions proposal must not change `app_data_dictionary` while `app_data_update` is required; `AppEphemeral` (`0x0009`) is refused; no GroupContext (Commit result or joined Welcome) may require `0x0000`, `0x0003`, `0x0004`, `0x0005` or `0x800a`; a `last_resort` (`0x0004`) KeyPackage entry must be empty. The producer (`MlsGroupManager.stageAppDataUpdate`) no longer stages a Remove of an absent entry: `setGroupImage(null)` on a group with no image throws instead of sending a Commit every receiver refuses. GroupContext `safe_aad` is not produced and is refused with every non-Marmot GroupContext entry, as before |
| #564 account identity proof v3 hardening | **Done**: an outer (KeyPackage-level) `0x8009` makes the KeyPackage unusable for invites (`KeyPackageUtils.isCryptographicallyValid`, `MarmotManager`'s invite decode); an Add whose KeyPackage holds outer `0x8009` or `0x8011` is refused when the group requires v3; GroupInfo never carries `0x8009`, nor `0x8011` when v3 is required (Welcome join check). Peer pins (`PeerPqKeyPins`): a Welcome leaf of a pinned account with no verified key holds the Welcome (DOWNGRADE), and a Commit that Adds a pinned account without a key raises the alert, as MDK's `peer_pq_keys.rs` does; a Commit never replaces or clears a pin. An invalid optional v3 already counted as missing; the shared-vs-local scope, the v2 requirement and seed handling were done in 2026-12-15 |
| #569 salted push `token_fingerprint` | **Done** (`mip05PushNotifications/PushTokenFingerprint.kt`, spec vector `sha256:6f84acbda1460b2190f07460`): our own push records and removals carry the salted value. Receivers validate only the form, so a legacy (unsalted) fingerprint from an older peer still parses. The kind 446 trigger's `created_at` is now fuzzed over two days (MDK #4445) |

## MDK `020739fe..fbe0dcaf`

| Change | Affects us | Status |
|---|---|---|
| #4445 salted push fingerprints, kind 446 timestamp fuzz | yes | done (above) |
| #4453 fuzzed timestamps for kinds 1984 external report, 1159 recovery, 446 | no for 1984/1159: we neither send nor read them | 446 done |
| #4452 / #4457 ReInit trees only from deployment Blossom hosts, custody of ReInit blobs | no: ReInit not implemented | none |
| #4356 a fresh key signs each encrypted-attachment upload | privacy, not wire | the app's attachment uploader signs with the account's uploader (open, Amethyst) |
| #4448 no NIP-42 auth on ephemeral publishes | privacy, not wire | not mirrored (relay client is quartz's) |
| #4441 spec wording; #4332 / #4333 / #4426 / #4458 internal refactors | no | none |

## Spec vs MDK, for the maintainer

- MDK master accepts a standalone admin AppDataUpdate proposal; this library still refuses every
  standalone proposal except SelfRemove, so a wn admin who proposes one without committing is not
  followed (no wn verb does that).
- MDK refuses only specific `AppEphemeral` contents; we refuse the proposal type.
- MDK does not yet apply the full #563 opaque rules (a Remove of an absent entry, one operation per
  id); a wn Commit that breaks them would be refused here and accepted by wn.
- ReInit (`0x8010`) validation from #563 waits for ReInit.

## Verification

marmot-kmp `:marmot:jvmTest` and `:marmot:testAndroidHostTest` pass (new: `ComponentReceiverRulesTest`,
`PushTokenFingerprintTest`, two `PeerPqKeyPinsTest` cases, the salted fingerprint and fuzzed trigger
in `MarmotPushCoordinatorTest`). Amethyst's headless harness against MDK master `fbe0dcaf` (matrix
cell B): every failure left is on the wn side:

- 70 / 88: MDK from #4325 fetches an invitation's tree automatically only from the deployment's own
  Blossom servers (White Noise's are `blossom.divine.video` and `blossom.ditto.pub`) and holds a
  Welcome that names another host until the user consents (`accept_external_tree_invite`, in the
  app bindings, not in wn-cli). An Amethyst invite by reference to a White Noise user therefore
  waits for that user's consent unless the tree sits on one of those hosts.
- 82: MDK caps a Commit at 64 KiB on a relay that states no limit (mdk#2332); ten 0x0020 Adds
  (about 14 KiB per KeyPackage) do not fit, and wn-cli does not split an invite. The harness now
  adds the rest one per Commit when wn refuses, and the test passes.
- 127-136: wn's kind 478 sends and the leaf refresh after it adopts a seed run on wn's own
  maintenance schedule; the same tests pass when run alone and fail at random points in the full
  sequence (Amethyst's report has the evidence).

The store releases of White Noise (Android 2026.11.17 = MDK 0.17.0, iOS 2026.11.23 = 0.19.0,
Android 2026.12.7 = 0.22.0) add:

- A group amy founds alone requires `0x8011` (account-identity-proof-v3.md, "New group creation"),
  and MDK publishes KeyPackages with a `0x8011` proof only from 0.24 (mdk#4210), so amy cannot add
  any released White Noise to it later; Amethyst now names the reason (`lacks_pq_identity`, the
  app's "their app does not support it yet") instead of reporting no KeyPackage. That follows the
  spec's SHOULD. The maintainer chose (2026-12-17) to relax it until White Noise ships 0.24:
  `NewGroupPqSelection.DEFAULT` is now `KEEP_V2`, which founds classical groups on `{0x8009}` as
  MDK's app does; a `0x0020` group still requires `{0x8011}`, and an admin can still require it
  later. Flip `DEFAULT` back to `REQUIRE_PQ_WHEN_ALL_CARRY` once 0.24 is released.
- MDK before 0.23 has no pairing ciphersuite check (mdk#4106): an existing wn device neither links
  nor refuses a post-quantum new device, and the link times out.
