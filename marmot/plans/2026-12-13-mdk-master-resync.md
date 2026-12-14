# Marmot spec + MDK master review (2026-12-13)

What changed upstream since the last sync point, and what this library does about it. The last
sync point was MDK v0.21.0 (`abf100f1`, the Amethyst harness pin) and the spec as of the 0.21
review.

## Baselines and heads

| Thing | Baseline | Head reviewed |
|---|---|---|
| Spec `marmot-protocol/marmot` | as of MDK v0.21.0 | `5befe84`, 2026-12-11 |
| MDK `marmot-protocol/mdk` | v0.21.0 `abf100f1` | master `c008da24`, 2026-12-13 (`wn 0.24.0-dev`); latest tag v0.23.0 `64d29df9` |

## Interop-relevant changes and their status here

| Change (spec PR / MDK) | Wire effect | Status |
|---|---|---|
| Kind 477 chat inventory `closed` count (#527) | a required field; MDK refuses a page without it | **Done**: sent and required; chats that take no same-account Add (no account-devices) are counted, not tokenised |
| Account-identity-proof v3 `0x8011` (ML-DSA-44), kind 490 | in every MDK HEAD KeyPackage; a group requires it only when the creator and every founding KeyPackage carry it | **Not implemented**. crypto-kmp now has ML-DSA-44, matching the spec's Fixture 1 (`AccountIdentityProofV3FixtureTest`). Producing the proof needs an account ML-DSA key that every device shares (kind 478 seed transfer) and a place to store it: a maintainer decision. Tolerated: MDK still invites us and links our devices |
| PQ Welcomes `0x8014`, kind 442 (HPKE MLKEM768-X25519) | MDK sends 442 only to KeyPackages with `0x8014` | **Done** (below, "Post-quantum Welcomes") |
| Ratchet tree by reference, `0xf2e1` (#543), kind 444 `ratchet_tree` tag, Blossom blob under the `ratchet-tree-v1` exporter | MDK ≥ 0.23 joins from one; MDK ≥ 0.24 sends one when the inline Welcome would not fit the invitee's inbox relay | **Done** (`features/ratchetTreeReference/`): KeyPackages advertise `0xf2e1` when the app gives a `RatchetTreeBlobs`; receive with every check of "Fetching and verification"; send (`RatchetTreeSendPolicy`) for founding and later Adds, inline fallback when no endpoint stores the blob. Deletion and re-upload **done**: each blob gets a fresh ephemeral key that signs its upload, and `RatchetTreeBlobLedger` keeps blob, key, roots and the latest `available_until`; `MarmotManager.maintainRatchetTreeBlobs` re-uploads the identical bytes where a host lost them and deletes everywhere after the deadline (30 days after upload when no Welcome released it), keeping the record where a host refuses |
| ReInit `0x8010`, kinds 462/463, deadline (#559) | | **Not implemented** |
| PQ seed transfer, kind 478 | device groups of PQ accounts | **Not implemented** (follows the `0x8011` decision) |
| Push v2 `0xf2e3`, kind 446 v2 | | **Not implemented** (crypto-kmp now has ML-KEM-768 and X-Wing) |
| Leaf instance `0x8013` | every MDK leaf advertises it; leaf refresh after a Welcome join | Tolerated (we accept those leaves and their Commits) and a GroupContext requiring it is refused. Not advertised: producing it means a founder leaf at creation, a joiner's post-join self-update and keeping it across every leaf update |
| `0x0020` PQ ciphersuite, multi-suite KeyPackage slots, kind 459 v2 | behind an MDK cargo feature, off by default; 0x0001 keeps kind 459 v1 | N/A while we run 0x0001 only |
| Device groups at the confirmed KeyPackage suite (#558), wider device-group bounds | | No change needed at 0x0001 |
| Admins turn account-devices on (#528) | | Already followed since 3.4.0 |
| Agents in chats, kinds 1201/1202 (#524/#525) | | **Done** (`foundation/appEvents/MarmotAgentItems.kt`): item, request and version (1009 + `e`, author-only, max `v`) rules; settled requests; 1201 is a timeline row, 1202 is not. Tested on the spec's 43 examples (`agents-in-chats-examples.json`) |
| Thread messages (kind 1111): root and parent | | `MarmotMessageReferences.threadRoot` / `threadParent` read them as MDK writes them |

## Post-quantum Welcomes (`0x8014`, kind 442)

- KeyPackages: each published (kind 30443) KeyPackage gets a fresh X-Wing key (`XWing.generateKeyPair`)
  as its `0x8014` entry in the KeyPackage-level `app_data_dictionary`, and its leaf lists `0x8014`.
  `KeyPackageRotationManager` keeps the private half per KeyPackage ref in its snapshot (a trailing
  section, still snapshot version 5) and drops it with the bundle. Private (kind 460) KeyPackages carry
  none.
- Inviting (`MarmotWelcomeSender`): a valid entry gets kind 442 (`MarmotPqWelcomeV1`, HPKE `0x647a` /
  HKDF-SHA384 / ChaCha20Poly1305, inside a NIP-59 wrap whose seal and rumor are by a fresh key `E2`);
  a malformed entry, or a leaf listing `0x8014` without one, fails closed (the KeyPackage is invalid,
  `KeyPackageUtils.isCryptographicallyValid`); no entry gets kind 444. The MLS Welcome is cut down to the
  invitee's single `EncryptedGroupSecrets` entry first, as MDK's `SplitWelcome` does.
- Receiving (`MarmotInboundProcessor.processPqWelcome`): strict framing, then trial decryption with every
  retained wrap key; one no key opens is for another device and is marked done, leaving every KeyPackage
  as it was. A GroupContext that requires `0x8014` or `0x8013` is refused.
- Spec vs MDK, for the maintainer:
  - The single-`EncryptedGroupSecrets` rule sits inside the `has_ratchet_tree == 1` clause of the
    receiver's step 6, so it reads as applying only to a Welcome with a tree reference. MDK always sends
    a single-entry Welcome. We send single-entry Welcomes and, on receipt, require it only with a tree
    reference (where the reference rules already do); otherwise the Welcome must cover the KeyPackage.
  - Step 2 says the rumor's `sig` must be absent; quartz's rumor type drops a `sig` field when parsing,
    so its absence cannot be checked here.
  - The wrap's `p` tag is checked as `["p", <us>]` and the only tag; a relay hint after the key is
    allowed (the spec's "exact" tag could be read as forbidding it).
  - MDK's HPKE library derives X-Wing keys with `DeriveKeyPair` (`pq_derive_keypair_seed`); the spec
    only needs fresh random keys, and crypto-kmp does not implement X-Wing `DeriveKeyPair`.
- Not done: kind 463 ReInit offers (`delivery_kind = 0x02`) and the ReInit-only consumption guard, with
  ReInit itself.

## Verification

Amethyst's `cli/tests/marmot/marmot-interop-headless.sh` against MDK master `c008da24` (full run, then
the tests fixed after it rerun alone): 61 pass, 0 fail, 10 recorded gaps (test 77, one line per item
above that is not implemented, plus in-group reports and large batched invites, which are not
exercised). New since the last sync: 70 (amy → wn by reference), 71 (wn → amy by reference, through
an inbox relay that advertises a small `max_message_length`), 72 (wn Welcome to two invitees), 73
(`add-members --admin`), 74 (description both ways), 75 (wn offline while amy commits), 76 (poll and
vote amy → wn), 78 (a consumed KeyPackage replaced), 79 (a group on two relays: every kind 445 on
both; wn reads back only the first, as MDK keeps one endpoint per group), 80 (a device link the new
amy device rejects: `codes_differ`, wn's roster unchanged). Against v0.23.0, 70 passes and 71 records
a gap: that release joins from a reference but never sends one.

## Found while testing against MDK (not upstream changes)

- `MarmotDeviceGroupManager.createChat` threw "addWithSiblings: nothing to add" for a chat with no
  member picked and no sibling KeyPackage held. **Fixed**: that chat is a group of one.
- `MarmotSystemRowDiff` reads a removal as "left" only when the committer is the departing account,
  so an admin's Commit of a member's SelfRemove shows "X removed Y". **Fixed**: `CommitProcessed`
  carries `departedBySelfRemove`, and the diff reads those as "left".
- Poll, report and push test vectors: MDK ships none as files (its `cgka-conformance-simulator/vectors`
  hold group-state journeys only); its cases are Rust unit tests. Polls (`MarmotPollsTest`, from
  `traits/src/polls.rs`) and reports (`MarmotReportsTest`, from `reporting.rs`) are ported case for
  case. Push v1 has `PushRecordStoreTest` and `MarmotPushCoordinatorTest`; no wn/wnd verb exists to
  test push across implementations (pinned or master). Push v2 stays **not implemented** (ML-KEM).
- **Open**: a 22-leaf group amy founds (A, then 20 amy accounts and a `wn` account, one Commit
  per invitee) splits once `wn` has joined: A and `wn` reach epoch 22 and read each other, the
  last amy members report 22 and still read A (apparently through a retained candidate branch), but A and `wn`
  never read them (on MDK v0.23.0 those members sometimes stay at 21). That reads as two Commits
  for epoch 22 with the members choosing the other one, so the fork choice or the retention of
  candidate branches is the place to look. amy alone, at 21 and 22 leaves, with a Commit from the
  newest leaf and every leaf sending after it, passes. Amethyst's interop test 82 (b) reproduces it.
