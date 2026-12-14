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
| Ratchet tree by reference, `0xf2e1` (#543), kind 444 `ratchet_tree` tag, Blossom blob under the `ratchet-tree-v1` exporter | MDK ≥ 0.23 joins from one; MDK ≥ 0.24 sends one when the inline Welcome would not fit the invitee's inbox relay | **Done** (`features/ratchetTreeReference/`): KeyPackages advertise `0xf2e1` when the app gives a `RatchetTreeBlobs`; receive with every check of "Fetching and verification"; send (`RatchetTreeSendPolicy`) for founding and later Adds, inline fallback when no endpoint stores the blob. Deletion and re-upload **done**: each blob gets a fresh ephemeral key that signs its upload, and `RatchetTreeBlobLedger` keeps blob, key, roots and the latest `available_until`; `MarmotManager.maintainRatchetTreeBlobs` re-uploads the identical bytes where a host lost them and deletes everywhere after the deadline (30 days after upload when no Welcome released it), keeping the record where a host refuses |
| Account-identity-proof v3 `0x8011` (ML-DSA-44), kind 490 | in every MDK HEAD KeyPackage; a group requires it only when the creator and every founding KeyPackage carry it | **Not implemented** (no ML-DSA in crypto-kmp). Tolerated: MDK still invites us and links our devices |
| PQ Welcomes `0x8014`, kind 442 (HPKE MLKEM768-X25519) | MDK sends 442 only to KeyPackages with `0x8014` | **Not implemented** (no ML-KEM in crypto-kmp); MDK sends us kind 444 |
| ReInit `0x8010`, kinds 462/463, deadline (#559) | | **Not implemented** |
| PQ seed transfer, kind 478 | device groups of PQ accounts | **Not implemented** |
| Push v2 `0xf2e3`, kind 446 v2 | | **Not implemented** (ML-KEM) |
| Leaf instance `0x8013` | every MDK leaf advertises it; leaf refresh after a Welcome join | Tolerated (we accept those leaves and their Commits) |
| `0x0020` PQ ciphersuite, multi-suite KeyPackage slots, kind 459 v2 | behind an MDK cargo feature, off by default; 0x0001 keeps kind 459 v1 | N/A while we run 0x0001 only |
| Device groups at the confirmed KeyPackage suite (#558), wider device-group bounds | | No change needed at 0x0001 |
| Admins turn account-devices on (#528) | | Already followed since 3.4.0 |
| Agents in chats, kinds 1201/1202 (#524/#525) | | **Done** (`foundation/appEvents/MarmotAgentItems.kt`): item, request and version (1009 + `e`, author-only, max `v`) rules; settled requests; 1201 is a timeline row, 1202 is not. Tested on the spec's 43 examples (`agents-in-chats-examples.json`) |
| Thread messages (kind 1111): root and parent | | `MarmotMessageReferences.threadRoot` / `threadParent` read them as MDK writes them |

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
