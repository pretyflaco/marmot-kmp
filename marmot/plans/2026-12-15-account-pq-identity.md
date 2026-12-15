# The account's post-quantum identity (`0x8011`)

`app-components/account-identity-proof-v3.md`, end to end: the proof, the seed, the group rules and
peer key pinning. Interop target: MDK master `c008da24` (`wn 0.24.0-dev`). MDK v0.23.0 has no
`0x8011`.

## What is where

| Piece | File |
|---|---|
| The 3,836-byte component: kind 490 template, TBS, create, validate (each failure has the spec's error code) | `appComponents/accountIdentityProof/AccountIdentityProofV3.kt` |
| The `{0x8009}` / `{0x8009, 0x8011}` / `{0x8011}` invariant, Shared vs Local scope, the per-leaf check | `.../AccountIdentityProofs.kt` |
| The seed: `AccountPqSeedStore` (the app's), `AccountPqIdentity` (load or generate, read back, `replaceSeed`) | `.../AccountPqIdentity.kt` |
| Peer key pins and alerts (MDK's `peer_pq_keys` semantics) | `.../PeerPqKeyPins.kt` |
| KeyPackages and leaves carry and advertise `0x8011` | `CurrentProfileGroupFactory` (overloads taking `pqIdentity`), `KeyPackageRotationManager.pqKeyPair` |
| Commit validation, anti-downgrade | `groups/MarmotGroupPolicy.validateIntroducedLeafProofs` |
| Founding `{0x8011}`, enabling it later, own-leaf refresh | `MlsGroupManager.stageFoundingAdd(requirePqIdentity)`, `stageRequireAccountIdentityProofV3`, `stageLeafRefresh(groupId, proof)` |
| Wiring, status for the UI, held Welcomes | `MarmotManager` (`pqIdentity`, `peerPqKeyPins`, `pqGroupStatus`, `requirePostQuantumIdentity`, `confirmPeerPqKey`) |
| Push v1 off in `0x8011` groups | `MarmotPushCoordinator.forbidsV1` |

## Rules as implemented

- **Seed.** 32 bytes (`xi`), stored by the app under its own key. `load` returns null only when the
  store confirms the seed is absent; anything else throws, and every operation that needs the key
  (a KeyPackage, a group, a leaf refresh) throws `AccountPqSeedUnavailableException`: nothing is
  minted without it. A confirmed-absent seed is generated from secure random (never from the nsec),
  written, and read back; a seed that does not read back is deleted and the call fails.
  `replaceSeed` keeps the previous seed when the new one does not read back.
- **Advertisement.** `0x8011` is advertised only when the manager has a `pqIdentity`, so a client
  without one looks like an old client. `SUPPORTED_COMPONENTS` is unchanged.
- **New groups.** `NewGroupPqSelection.REQUIRE_PQ_WHEN_ALL_CARRY` (default): `{0x8011}` when the
  creator and every founding invitee carry a valid `0x8011`, else `{0x8009}`. `KEEP_V2` always picks
  `{0x8009}` (MDK's app pins this for classical suites; see "Open questions").
- **Enabling it later.** An admin commits `0x8011` into `app_components` once every other leaf
  carries a valid proof; its own leaf is refreshed in the same Commit. `dropV2` afterwards removes
  `0x8009`. Stray GroupContext `0x8011` data is removed in the same Commit.
- **Anti-downgrade.** A Commit that stops requiring `0x8011` fails (`authorization_failed`).
  GroupContext `0x8011` data in a group that requires it is invalid.
- **Own leaf.** A leaf without `0x8011`, or with a proof for another key (lost seed), counts as
  stale. A changed key is refreshed at once; a missing one within the usual random window.
- **Pins.** First verified contact pins. A KeyPackage showing another key is refused
  (`peer_pq_key_unconfirmed`); a Welcome is held until the user confirms (the wrap is not marked
  terminal, and the rumor is kept in `heldWelcomeStore`, which the app encrypts, because an app's
  relay cursor moves past the wrap: `restoreAll` reads it back); a Commit that shows another key, or drops
  the proof, raises `KEY_CHANGED` / `DOWNGRADE` and still applies. `confirm` re-pins and retries held
  Welcomes; `dismiss` keeps the pin. The own account is never pinned; at most 1,024 alerts.
- **Push.** marmot-kmp has only push v1, which the spec makes advisory-invalid in a `0x8011` group:
  `forbidsV1` makes every v1 build and apply a no-op there.

## Differences from MDK

- MDK fails the account open at start when the seed store fails; here each operation fails closed.
- MDK's app keeps `{0x8009}` for classical suites (push v2 readiness). The default here follows the
  spec's selection rule; `KEEP_V2` gives MDK's behaviour.
- Private (kind 460) KeyPackages for a sibling carry `0x8011` too.

## Open questions (maintainer)

- New-group selection default: the spec rule (current, `NewGroupPqSelection.DEFAULT`), MDK's
  `{0x8009}`, or `{0x8009, 0x8011}`.
- Kind 478 seed transfer: built, see below.

## Kind 478: the account's seed between its devices

`MarmotDeviceGroupManager` ("The account's post-quantum seed"), as MDK's `holds_account_key`:

- Content `{"v":1,"to":<slot>,"seed":<64 hex>}`, no tags, decoded exactly (`AccountPqSeedTransfer`).
  Sent only in a `0x0020` device group, by the linker, to each ACTIVE device it linked whose leaf
  proves another key, and only while this device's own leaf proves the key the store holds.
- Repeats: at once, then 1 h, x4 each time, capped at 24 h; memory only. A recipient leaf that
  proves another key than when the seed went out starts over. `accountPqSeedSent` only after a
  relay took the event.
- Receiver: the store first (`replaceSeed`), then `MarmotManager.onAccountPqKeyAdopted`, which
  makes KeyPackages and leaves stale. Leaves refresh after MDK's 0-15 min jitter
  (`pqKeyChangeRefreshWindowSecs`). Refusals: `SeedRefusal`. A seed for another slot is ignored.
- Hold: a new device whose linker proves another key issues no private KeyPackages (no 460, no
  answer to a 459) until it adopted or `linked_at + 1 h`.
- MDK #4237: with `0x0020` on and no device group, the device group is founded at `0x0020`;
  `linkRefusal` gives `CANNOT_LINK` / `UPDATE_NEW_DEVICE` / `UPDATE_THIS_DEVICE`, and
  `ExistingDevicePairing.refuse` tells the new device `cannot_link` before any answer.
- ReInit: refused in a device group (`MarmotGroupPolicy`); a chat that took one is frozen
  (`MarmotGroupReInitializedException`, `MarmotManager.isReInitialized`).

Differences from MDK: the `0x0020` history key (X-Wing) is derived from the tag seed with its own
label (`HistoryKeys.keyPair(seed, suite)`); MDK stores a random one. Not built: the `other_pq_key`
sign-in flag (MDK #4241).
