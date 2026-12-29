# JIT and LiveContainer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Start apps with JIT, and install, set up and feed LiveContainer.

**Architecture:** `ddi.py` puts Apple's developer image on the device; `debug.py` launches an app and speaks to debugserver; `jit.py` answers apps that ask for executable memory. `livecontainer.py` handles its app group, certificate, pairing file and links.

**Tech Stack:** Units from plans 5 and 6.

**Spec:** `docs/superpowers/specs/2026-12-29-icestore-design.md`, sections 4, 8.

## Global Constraints

All of `2026-12-29-00-roadmap.md#global-constraints`, and:

- Behaviour reference: BariStore `device/jit.py`, `lcapps.py`, `links.py` (MIT). StikDebug's and LiveContainer's sources are AGPL and stay closed.
- The developer image comes from `https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main/PersonalizedImages/`; every file is checked against the hashes in its `BuildManifest`.
- Certificates and pairing files are handed to another app only after a question naming the app and what it can do with them.

## Review Focus

1. Device restarted since the last JIT: the image is installed again; off Wi-Fi the user is told when to switch networks. (Task 1)
2. App crashes or is closed while being served: the task ends, no stuck debugger. (Task 3)
3. App without `get-task-allow`: says it must be installed with Icestore first. (Task 2)
4. Another app has taken the `livecontainer://` link: Icestore cannot know who opens it; it warns and prefers the direct way through the device session. (Task 4)
5. Two LiveContainer copies with different team or group: the right one is used. (Task 4)

---

### Task 1: Developer image

**Files:** Create `icestore/device/ddi.py`; test `tests/device/test_ddi.py`.

**Interfaces produced:** `ddi.ready(session) -> bool`; `ddi.prepare(client, store, facts: Facts, progress) -> Prepared` (online half: files and Apple's ticket); `ddi.install(session, prepared, progress)` (device half); `ddi.facts(session) -> Facts(chip_id, board_id, ecid, nonce, ios, has_txm)`; `class NeedsTicket(Exception)`.

iOS 26.4 and later: cryptex through `com.apple.security.cryptexd.remote`; earlier: `com.apple.mobile.mobile_image_mounter` with a personalised image. Tickets come from `https://gs.apple.com/TSS/controller?action=2`; its certificate leads to Apple's own root, which `core.net` already trusts. A ticket is kept with device, image and nonce, and used again while they match.

- [ ] **Step 1: Failing tests:** `test_cryptex_on_26_4`, `test_mounter_on_18`, `test_kept_ticket_used_when_nonce_matches`, `test_changed_nonce_raises_NeedsTicket`, `test_file_with_wrong_hash_refused`, `test_tss_refusal_text`, `test_already_installed_does_nothing`.
- [ ] **Step 2:** Implement, pass, commit `Install the developer image`.

### Task 2: Launch and attach

**Files:** Create `icestore/device/debug.py`; test `tests/device/test_debug.py`, extend `tests/mock/device.py` with a small debugserver.

**Interfaces produced:** `debug.launch(session, identifier, stopped: bool, arguments: list[str]) -> int` (process ID, through `com.apple.coredevice.appservice`); `Debugger.open(session)` (`com.apple.internal.dt.remote.debugproxy`): `.attach(pid) -> Stop`, `.resume(signal=0) -> Stop`, `.read(addr, n)`, `.write(addr, data)`, `.register(name) -> int`, `.set_register(name, value)`, `.detach()`; `Stop(signal, thread, pc, exited: bool)`; `class NotDebuggable(Exception)`.

- [ ] **Step 1: Failing tests:** `test_launch_request_shape`, `test_packet_checksums_and_acks`, `test_run_length_and_escaped_bytes`, `test_attach_refused_is_NotDebuggable`, `test_app_exit_is_reported`, `test_detach_on_any_error`.
- [ ] **Step 2:** Implement, pass, commit `Launch and attach to apps`.

### Task 3: JIT

**Files:** Create `icestore/device/jit.py`; modify `app.py`, `apps.js`, `host/base.py` (`keep_running(on: bool)`), `host/ashell.py`; test `tests/device/test_jit.py`.

**Interfaces produced:** `jit.requests(ipa_or_app) -> set[Literal["universal","legacy"]]` (found while signing); `jit.enable(app, task, identifier, arguments=()) -> None`; command `icestore jit IDENTIFIER`.

Without TXM: attach, detach, done. With TXM the app stays attached and is served:

| App asks with | Icestore does |
|---|---|
| `brk #0xf00d`, x16 = 1 | makes region x0, length x1 executable by writing one byte in each 16 KB page through the debugger, then steps over |
| `brk #0xf00d`, x16 = 0 | detaches |
| `brk #0x69` | prepares one region, then detaches |
| anything else | gives the signal back to the app |

A region is at most 4 GB and must be page aligned. Serving runs on its own thread and session. In a-Shell the process is kept alive with Picture in Picture; the page explains that a-Shell must stay open in the background. User-supplied JavaScript scripts are not in this release.

- [ ] **Step 1: Failing tests:** `test_without_txm_attach_detach`, `test_universal_region`, `test_two_regions_then_let_go`, `test_legacy_region`, `test_other_signal_passed_on`, `test_huge_or_unaligned_region_refused`, `test_app_quits_while_served`, `test_tunnel_lost_while_served`, `test_no_image_and_offline_guides_network_switch`.
- [ ] **Step 2:** Implement, pass, commit `Add JIT`.

### Task 4: LiveContainer

**Files:** Create `icestore/library/livecontainer.py`, `icestore/web/page/livecontainer.js`; modify `library/install.py`, `web/api.py`; test `tests/library/test_livecontainer.py`.

**Interfaces produced:** `livecontainer.kind(ipa) -> Literal["livecontainer","livecontainer+sidestore"] | None`; `.group(original_id, team, with_sidestore) -> str`; `.extra_info(kind, identity, udid, group) -> dict` (`ALTAppGroups`, `ALTCertificateID`, `ALTDeviceID`; for the SideStore kind also `ALTCertificate.p12`); `.certificate_link(p12, password) -> str`; `.install_link(url) -> str`; `.apps(session, identifier) -> list[GuestApp(folder, identifier, name, version)]`; `.launch(app, task, identifier, folder, jit: bool)`; `.place_pairing(session, identifier, record)`.

Values: group `group.com.kdt.livecontainer.TEAM`, or `group.com.SideStore.SideStore.TEAM` for the combined build. Guest apps are read through house_arrest from `Documents/Applications/*.app`. A guest is started by launching LiveContainer with arguments `-selected FOLDER`. `place_pairing` writes only `public_key`, `private_key`, `identifier`, `alt_irk`, at these paths in the app's container:

| App | Files | Preferences to set |
|---|---|---|
| SideStore | `/Documents/ALTPairingFile.mobiledevicepairing`, `/Documents/PairingFile_RemoteRP.plist` | `/Library/Preferences/IDENTIFIER.plist` |
| LiveContainer + SideStore | the same two under `/Documents/SideStore` | `/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist` |
| AltStore | `/Documents/ALTPairingFile.plist` | none |
| StikDebug | `/Documents/pairingFile.plist` | none |

Preferences, merged into what is there: `isPairingReset: false`, `activePairingProtocol: "rppairing"`.

- [ ] **Step 1: Failing tests:** `test_group_for_both_kinds`, `test_extra_info_keys`, `test_second_copy_shares_group`, `test_copy_of_other_team_keeps_its_own_group`, `test_link_hand_over_warns_and_direct_way_is_preferred`, `test_certificate_only_after_consent`, `test_pairing_file_has_four_keys`, `test_guest_list_ignores_broken_plists`, `test_guest_launch_arguments`, `test_guest_with_jit_uses_universal`, `test_new_certificate_marks_livecontainer_for_update`.
- [ ] **Step 2:** Implement, pass, commit `Support LiveContainer`.

### Task 5: Hand-over to other tools, and app changes

**Files:** Create `icestore/library/partners.py`; modify `install.js`; test `tests/library/test_partners.py`.

**Interfaces produced:** `partners.for_app(identifier) -> Partner(name, wants: set["pairing","certificate"]) | None` for SideStore, AltStore, StikDebug, LiveContainer; install options in the page: name, identifier, icon, added `.dylib`, Increased Memory Limit.

- [ ] **Step 1: Failing tests:** `test_unknown_app_gets_nothing`, `test_offer_after_install_not_before`, `test_custom_identifier_checked` (letters, digits, `-`, `.`, at least two parts), `test_options_remembered_for_refresh`.
- [ ] **Step 2:** Implement, pass, commit `Hand pairing files to other tools`.

### Task 6: DEVICE GATE and second release

- [ ] **Step 1:** User tests, recorded in `docs/device-results.md` with model and iOS: JIT for one emulator; again after a restart; LiveContainer installed, certificate handed over, one guest app started with and without JIT.
- [ ] **Step 2:** Update `README.md`; build a release. **Ask before publishing.**
