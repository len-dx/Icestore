# Install, Refresh and No-Wi-Fi Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** First release: install, refresh and delete apps from the page or a Shortcut, with or without Wi-Fi.

**Architecture:** A registry records what Icestore installed. Every job is split into an online half (Apple, downloads, signing) and a device half. A connection guide decides when each half can run and what to ask the user.

**Tech Stack:** Units from plans 1 to 5; pytest with all mock peers joined.

**Spec:** `docs/superpowers/specs/2026-12-29-icestore-design.md`, sections 1, 3, 4.

## Global Constraints

All of `2026-12-29-00-roadmap.md#global-constraints`, and:

- The online half never touches the device and the device half never touches the internet.
- Refresh never changes an app's version and never deletes its data.
- One failing app does not stop the others.

## Review Focus

1. Airplane Mode turned on too early or off too soon: waits and says which way to switch. (Task 2)
2. a-Shell closed after signing but before installing: next start offers to go on without signing again. (Task 3)
3. App deleted on the phone by hand: refresh forgets it quietly. (Task 4)
4. Two Apple IDs: each app is renewed with the one that signed it. (Task 4)
5. Profile already expired: the app is signed and installed again, data kept. (Task 4)

---

### Task 1: Registry and kept IPAs

**Files:** Create `icestore/library/{__init__,registry,shelf}.py`; tests `tests/library/test_{registry,shelf}.py`.

**Interfaces produced:**
- `@dataclass Installed: identifier, original, name, version, build, account_id, team_id, cert_serial, app_ids: dict[str, str], groups, profile_uuids, expires: float, options: Options, ipa: str | None, source: str | None, installed_at`
- `Registry(store)`: `.all()`, `.get(identifier)`, `.put(app)`, `.remove(identifier)`, `.reconcile(device: list[DeviceApp]) -> list[Installed]` (returns those gone from the device)
- `Shelf(store)`: `.add(path) -> str` (SHA-256 name), `.path(id) -> Path | None`, `.size() -> int`, `.drop(id)`, `.clean(keep: set[str])`

- [ ] **Step 1: Failing tests:** `test_round_trip_all_fields`, `test_unknown_fields_from_newer_version_kept`, `test_reconcile_returns_missing`, `test_same_ipa_stored_once`, `test_clean_keeps_used`, `test_damaged_registry_kept_aside_and_reported`.
- [ ] **Step 2:** Implement, pass, commit `Add registry`.

### Task 2: Connection guide

**Files:** Create `icestore/library/connection.py`; test `tests/library/test_connection.py`.

**Interfaces produced:** `Connection(host, route_check, online_check)`: `.for_apple(task)`, `.for_device(task) -> Session`, `.release()`. Each blocks until usable or `Cancelled`, asking when the user must act and going on by itself when the change is noticed (checked every second).

| Situation | `for_apple` | `for_device` |
|---|---|---|
| Wi-Fi, VPN on | go | go |
| Wi-Fi, VPN off | go | "Turn on the loopback VPN", button opens it |
| Mobile data | go | "Turn on Airplane Mode. Keep the VPN on." |
| Airplane Mode, VPN on | "Turn off Airplane Mode" | go |
| Nothing | "Connect to the internet" | "Turn on the loopback VPN" |

An open session is used again after an `alive()` check.

- [ ] **Step 1: Failing tests:** one per table cell; `test_goes_on_without_a_tap_when_state_changes`, `test_airplane_mode_too_early_says_turn_it_off`, `test_airplane_mode_off_during_device_half_says_turn_it_on`, `test_cancel_while_waiting`, `test_dead_session_is_opened_again`, `test_not_paired_starts_pairing_question`, `test_airplane_mode_with_wifi_on_counts_as_wifi`.
- [ ] **Step 2:** Implement, pass, commit `Guide the user between networks`.

### Task 3: Install

**Files:** Create `icestore/library/install.py`; test `tests/library/test_install.py`, `tests/test_end_to_end.py`.

**Interfaces produced:** `install.run(app: App, task: Task, job: InstallJob(ipa_id, options, account_id, source)) -> Installed`; `install.resume(app, task, saved: dict)`.

Stages, saved in this order: `read` → `apple` (team, device registration, certificate, App IDs, profiles) → `sign` → `signed` (output path and SHA-256 in `task.keep`) → `send` → `confirm` → `record`. The device's UDID is the one `check_device` saved (plan 5), so Apple's half can run before any device session. On `InstallUnknown`, `confirm` uses `apps.landed`. The signed file is deleted after `record`.

After sending on mobile data, tell the user to turn Airplane Mode off when iOS needs to check the certificate, and that a first app needs Settings › General › VPN & Device Management › Trust.

- [ ] **Step 1: Failing tests:** `test_install_end_to_end_with_mocks` (mock Apple, mock device), `test_all_apple_work_done_before_device` (order of calls on mobile data), `test_resume_after_sign_does_not_sign_again`, `test_resume_with_changed_signed_file_signs_again`, `test_unknown_result_checked_not_resent`, `test_replacing_app_of_other_tool_asks`, `test_three_app_limit_message`, `test_extension_failure_offers_drop_extensions`, `test_not_enough_space_checked_before_start` (needs 2.5 times the IPA).
- [ ] **Step 2:** Implement, pass, commit `Install apps end to end`.

### Task 4: Refresh and delete

**Files:** Create `icestore/library/refresh.py`; test `tests/library/test_refresh.py`.

**Interfaces produced:** `refresh.plan(app, installed, device_apps, now) -> list[Step(identifier, how: Literal["profile","sign","skip","forget"], why)]`; `refresh.run(app, task, identifiers: list[str] | None) -> Summary(refreshed, skipped: list[tuple[str, str]], next_expiry)`; `refresh.remove(app, task, identifier)`.

`profile` when the certificate is still ours and valid, the device has the same version and signer, and every entitlement in the signed app is in the new profile. `sign` when not, using the kept IPA. `skip` when neither is possible, with the reason. Profiles are fetched for all apps first, at most 3 at a time, then installed in one device session. Old profiles for the same App ID are removed only after the new one is accepted, and only those of our team.

- [ ] **Step 1: Failing tests:** `test_valid_certificate_uses_profile_only` (nothing uploaded), `test_expired_profile_signs_again`, `test_changed_certificate_signs_again`, `test_each_account_used_for_its_apps`, `test_one_failure_does_not_stop_others`, `test_deleted_app_forgotten`, `test_missing_ipa_is_skip_with_reason`, `test_old_profiles_removed_after_new`, `test_profiles_of_other_tools_untouched`, `test_mobile_data_asks_for_airplane_once_for_five_apps`.
- [ ] **Step 2:** Implement, pass, commit `Refresh apps`.

### Task 5: My Apps and install screens

**Files:** Create `icestore/web/page/{apps,install}.js`; modify `web/api.py`, `app.py`; test `tests/web/test_apps_page.py`.

**Interfaces produced:** API `GET apps`, `POST ipas` (upload), `POST ipas/link {url}`, `GET ipas/{id}`, `POST install`, `POST refresh {ids | null}`, `DELETE apps/{id}`, `POST apps/{id}/resign`, `GET storage`, `POST storage/clean`.

My Apps lists name, version, days left (red under 2), and **Refresh all**. The install sheet shows name, version, size, permissions the app asks for, extensions, and Apple ID; choices beyond that sit under **More options**.

- [ ] **Step 1: Failing tests:** `test_days_left_and_expired`, `test_install_sheet_defaults` (extensions kept, single App ID), `test_unfinished_install_offers_continue`, `test_delete_asks_and_names_data_loss`, `test_link_shows_app_before_install`, `test_clean_never_removes_installed_apps_ipas_without_asking`.
- [ ] **Step 2:** Implement, pass, commit `Add My Apps`.

### Task 6: Shortcuts

**Files:** Modify `icestore/__main__.py`, `host/ashell.py`; create `docs/shortcuts.md`; test `tests/test_commands.py`.

**Interfaces produced:** `icestore refresh [--if-under DAYS]` prints one line, such as `3 apps refreshed, valid for 7 days. Not refreshed: Delta (no saved file).`; exit code 0 when all worked, 1 otherwise. `icestore install FILE`.

Without a page a question cannot be shown: the command stops with what to do. It calls a-Shell's `progress N/M text` at least every 5 seconds for Execute Long Command (iOS 27).

- [ ] **Step 1: Failing tests:** `test_refresh_line`, `test_question_without_page_exits_with_hint`, `test_if_under_skips_fresh_apps`, `test_running_store_does_the_work` (the command hands over instead of running twice), `test_progress_reported`.
- [ ] **Step 2:** Implement, pass, commit `Add commands for Shortcuts`.

### Task 7: DEVICE GATE and first release

- [ ] **Step 1:** Write `README.md`: what it needs, set-up, limits, what is stored where, how to remove everything.
- [ ] **Step 2:** User test list in `docs/device-results.md`: install on Wi-Fi; install on mobile data then Airplane Mode; refresh all in both; close a-Shell after "signed" and go on; delete; refresh from a Shortcut; app data still there after refresh.
- [ ] **Step 3:** Load the `security-and-hardening` skill and review storage, server, input parsing and logs. Fix findings with tests.
- [ ] **Step 4:** Build a release. **Ask the user before publishing.**
