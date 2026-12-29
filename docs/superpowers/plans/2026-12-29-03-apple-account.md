# Apple ID and Portal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sign in with an Apple ID and obtain a certificate, App ID and provisioning profile.

**Architecture:** `gsa.py` speaks GrandSlam (Apple's sign-in service) using SRP-6a. `portal.py` speaks the developer service Xcode uses. Both take an Anisette `Provider` and HTTP `Client`.

**Tech Stack:** Python 3.13, `core.crypto`, `core.net`, pytest with a mock Apple server.

**Spec:** `docs/superpowers/specs/2026-12-29-icestore-design.md`, sections 4, 5, 6.

## Global Constraints

All of `2026-12-29-00-roadmap.md#global-constraints`, and:

- The limits of spec section 6 are exact and are tested.
- Certificates are never revoked without a question the user answered.
- The model in every GrandSlam header equals the one the Anisette identity was provisioned with; otherwise Apple answers `-22410`.

## Review Focus

1. Password with non-ASCII characters or leading spaces: sent exactly as typed. (Task 1)
2. Account with no trusted device, only SMS, or several numbers: a way to get a code is always offered. (Task 2)
3. Sign-in expires in the middle of an install: asks to sign in, then goes on. (Task 4)
4. The free team already has its certificate from another tool: explains what revoking breaks, default is cancel. (Task 5)
5. All App IDs used: says when the next one frees up. (Task 5)

---

### Task 1: Sign-in

**Files:** Create `icestore/apple/{__init__,errors,gsa}.py`, `tests/mock/apple.py`; test `tests/apple/test_gsa.py`.

**Interfaces produced:**
- Consumes `core.srp` (plan 2 task 1) with `srp.GRANDSLAM`
- `gsa.GrandSlam(client, provider)`: `.login(email, password) -> Step`; `Step = SignedIn(session) | NeedsCode(session, devices: bool, already_sent: bool)`
- `@dataclass Session: email, adsid, idms_token, session_key, c, first_name, last_name`
- `errors.AppleError(code: int, text: str)`, `WrongPassword`, `IdentityRefused`, `Throttled(retry_after)`, `SessionEnded`, `HeaderBug`

**Protocol values.** Service URL is `gsService` from the lookup. Body `{"Header": {"Version": "1.0.1"}, "Request": {...}}`. Request 1: `A2k`, `cpd`, `o: "init"`, `ps: ["s2k","s2k_fo"]`, `u`. Password key: SHA-256 of the password; for `s2k_fo` its lower-case hex; then PBKDF2-HMAC-SHA256 with Apple's salt and `i`, 32 bytes; `x` without user name. Request 2: `M1`, `c`, `cpd`, `o: "complete"`, `u`. Check `M2`. Decrypt `spd` with AES-256-CBC, key and first 16 IV bytes from HMAC-SHA256(session key, `extra data key:` / `extra data iv:`). `Status.au`: `trustedDeviceSecondaryAuth`, `secondaryAuth`, `repair`; `hsc` 409 means a code was already sent; 434 (`-22421`) carries resync data. Both requests carry `X-Apple-I-Client-Bundle-Id: app.icestore` and `X-Apple-Client-App-Name: Icestore` (BariStore sends its own name here in the same way); without them Apple answers `-20970`.

Reject `i` outside 1..1,000,000, `B % N == 0`, and any protocol other than the two.

- [ ] **Step 1: Failing tests:** against the mock, which holds a real SRP server: `test_login_without_second_factor`, `test_password_unicode_and_spaces_exact`, `test_wrong_password_not_retried` (one attempt counted), `test_bad_M2_refused`, `test_434_resyncs_once`, `test_29004_new_identity_max_3`, `test_429_stops`, `test_20970_and_22410_are_HeaderBug`, `test_app_identity_headers_sent`, `test_huge_iteration_count_refused`, `test_password_never_logged`.
- [ ] **Step 2:** Implement, pass, commit `Add GrandSlam sign-in`.

### Task 2: Second factor

**Files:** Modify `icestore/apple/gsa.py`; test `tests/apple/test_second_factor.py`.

**Interfaces produced:** `GrandSlam.ways(session) -> Ways(devices: bool, numbers: list[Number(id, shown, mode)])`, `.send_code(session, way)`, `.check_code(session, way, code: str) -> None` (raises `WrongCode`), `class WrongCode(AppleError)`. After a code is accepted the caller calls `login` again.

Every request adds the Anisette headers and `X-Apple-Identity-Token` = base64 of `adsid:GsIdmsToken`. Codes are 6 digits after removing spaces and dashes.

| Action | Request |
|---|---|
| List ways | `GET https://gsa.apple.com/auth` (JSON): `trustedPhoneNumbers[] {id, numberWithDialCode, pushMode}`, `noTrustedDevices` |
| Code to devices | `GET` lookup URL `trustedDeviceSecondaryAuth` |
| Check device code | `GET` lookup URL `validateCode`, header `security-code` |
| Code by phone | `PUT https://gsa.apple.com/auth/verify/phone` `{"phoneNumber": {"id": N}, "mode": "sms" or "voice"}` |
| Check phone code | `POST https://gsa.apple.com/auth/verify/phone/securitycode`, same body plus `"securityCode": {"code": "123456"}` |

`-21669` is a wrong code. `-22979` and `-22981` mean a code was sent recently and still works. HTTP 412 lists the number Apple expects: use that one, once.

- [ ] **Step 1: Failing tests:** `test_device_code`, `test_sms_code_to_second_number`, `test_sms_only_account_offers_numbers`, `test_already_sent_code_is_not_sent_again`, `test_wrong_code_can_be_tried_again`, `test_too_many_codes_message` (service error shown in plain words), `test_code_with_spaces`, `test_no_way_at_all_names_apple_id_website`.
- [ ] **Step 2:** Implement, pass, commit `Add second factor`.

### Task 3: Accounts and Xcode token

**Files:** Create `icestore/apple/accounts.py`; modify `gsa.py`; test `tests/apple/test_accounts.py`.

**Interfaces produced:** `GrandSlam.app_token(session) -> Token(value, expires: float)`; `Accounts(store)`: `.list() -> list[Account]`, `.current()`, `.select(id)`, `.add(session, token)`, `.remove(id)`, `.token(id) -> Token` (renews when under 5 minutes are left); `Account(id, email, name, team_id, session, token)`; `Account.shown -> str` (`l***@example.com`).

Token request: `app: ["com.apple.gs.xcode.auth"]`, `c`, `checksum` = HMAC-SHA256(session key, `apptokens` + adsid + app), `cpd`, `o: "apptokens"`, `u: adsid`, `t: idms_token`. Answer `et`: `XYZ` (also the AAD), 16-byte nonce, then AES-256-GCM data and tag; plist with `status-code` 200 and `t[app].token`, `.expiry` in milliseconds.

- [ ] **Step 1: Failing tests:** `test_token_decrypts`, `test_token_with_wrong_prefix_refused`, `test_expired_token_renewed_once_for_parallel_callers`, `test_two_accounts_kept_apart`, `test_remove_deletes_files`, `test_files_are_private`, `test_state_shows_masked_email`.
- [ ] **Step 2:** Implement, pass, commit `Add accounts and Xcode token`.

### Task 4: Portal client

**Files:** Create `icestore/apple/portal.py`; extend `tests/mock/apple.py`; test `tests/apple/test_portal.py`.

**Interfaces produced:** `Portal(client, provider, accounts, account_id)`: `.teams() -> list[Team(id, name, free: bool)]`, `.devices(team)`, `.add_device(team, udid, name) -> bool`, `.certificates(team) -> list[Cert(serial, name, machine_name, machine_id, expires, der)]`, `.submit_csr(team, csr, machine_name, machine_id) -> Cert`, `.revoke(team, serial)`, `.app_ids(team) -> list[AppId(id, identifier, name, features, expires)]`, `.add_app_id(team, identifier, name)`, `.set_features(team, app_id, features: dict)`, `.groups(team) -> dict[str, str]`, `.add_group(team, identifier, name)`, `.assign_groups(team, app_id, group_ids)`, `.add_memory_limit(team, app_id)`, `.profile(team, app_id) -> bytes`; `PortalError(code, text)`.

`POST https://developerservices2.apple.com/services/QH65B2/{ios/}ENDPOINT.action?clientId=XABBG36SBA`, XML plist body with `clientId`, `protocolVersion: "QH65B2"`, `requestId` (new UUID), `userLocale: ["en_US"]`, `teamId`. `listTeams` has no `ios/`. Headers: Anisette, `X-Apple-GS-Token`, `X-Apple-I-Identity-Id`, `X-Xcode-Version: 14.2 (14C18)`, `X-Apple-App-Info: com.apple.gs.xcode.auth`, and client info naming Xcode, `<MODEL> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>` with the identity's model. The account gate confirms this string; without an Xcode name Apple may answer `1100`. Memory limit: `PATCH https://developerservices2.apple.com/services/v1/bundleIds/ID`, `application/vnd.api+json`, capabilities `INCREASED_MEMORY_LIMIT` and `EXTENDED_VIRTUAL_ADDRESSING` together, then the first alone if refused.

Only read calls are repeated, after 1 and 3 seconds, on network errors and HTTP 5xx. A create call whose answer was lost is followed by a list call before trying again.

- [ ] **Step 1: Failing tests:** `test_request_shape` (URL, body keys, headers), `test_401_and_1100_raise_SessionEnded`, `test_reads_retry_creates_do_not`, `test_lost_create_answer_is_looked_up`, `test_headers_reused_for_30_s`, `test_memory_limit_falls_back_to_one_capability`, `test_name_is_reduced_to_letters_digits_spaces`, `test_session_ended_asks_and_continues` (task with a sign-in question goes on at the same stage).
- [ ] **Step 2:** Implement, pass, commit `Add developer portal client`.

### Task 5: Certificate and App ID rules

**Files:** Create `icestore/apple/{identity,appids}.py`; tests `tests/apple/test_{identity,appids}.py`.

**Interfaces produced:**
- Consumes `core.types.SigningIdentity`, `BundleNeed`. `identity.ensure(portal, team, store, ask) -> SigningIdentity`; `identity.export_p12(identity, password) -> bytes`; `identity.import_p12(data, password, portal, team) -> SigningIdentity`; `identity.csr(key) -> bytes`
- `appids.target_id(original: str, team: str) -> str` (`original.TEAM`, unchanged when it already ends so); `appids.ensure(portal, team, bundles: list[BundleNeed], single: bool, ask) -> dict[str, tuple[AppId, bytes]]` (bundle identifier → App ID and profile)

Rules: reuse the certificate when Apple still lists one matching our key. On `7460` (limit reached) ask, naming the machine each certificate belongs to; buttons **Cancel** (default), **Use a certificate file**, **Replace certificate**. `single=True` gives extensions the main app's App ID and profile. App ID limit on a free team is 10 per 7 days.

- [ ] **Step 1: Failing tests:** `test_reuses_matching_certificate`, `test_limit_asks_and_cancel_revokes_nothing`, `test_replace_revokes_only_the_chosen_one`, `test_p12_round_trip`, `test_p12_wrong_password`, `test_p12_of_other_team_refused`, `test_target_id_idempotent`, `test_single_mode_uses_one_app_id`, `test_no_app_ids_left_shows_date`, `test_groups_created_then_assigned`, `test_csr_verifies_with_openssl` (skipped when `openssl` is missing).
- [ ] **Step 2:** Implement, pass, commit `Add certificate and App ID rules`.

### Task 6: Sign-in screens

**Files:** Modify `icestore/app.py`, `icestore/web/api.py`; create `icestore/web/page/account.js`; test `tests/web/test_account_page.py`.

**Interfaces produced:** tasks `signin`; API `POST signin {email, password}`, `GET accounts`, `POST accounts/{id}/select`, `DELETE accounts/{id}`, `GET certificates`, `POST certificates/export`, `POST certificates/import`, `POST anisette {mode: "local" | "remote", url}`.

Before the first sign-in the page says: Icestore imitates Apple's own software to sign in; Apple could restrict the account; a spare Apple ID is safer; the password stays on this device.

- [ ] **Step 1: Failing tests:** `test_first_sign_in_shows_notice_once`, `test_code_screen_offers_other_ways`, `test_password_field_emptied_after_send`, `test_remote_mode_names_the_server_and_what_it_receives`.
- [ ] **Step 2:** Implement, pass, commit `Add sign-in screens`.

### Task 7: ACCOUNT GATE

**Files:** Create `tools/live/account.py`.

Uses a real Apple ID. **The user runs it and types the password; ask first, and recommend a spare account.**

- [ ] **Step 1:** `python tools/live/account.py signin`: sign-in, code, token. Prints stages and codes only.
- [ ] **Step 2:** `... teams` then `... profile --udid UDID --bundle com.example.icetest`. It shows existing certificates first and never revokes.
- [ ] **Step 3:** **Pass:** a profile that lists the device and our certificate. Record codes seen and the working Xcode client info in `docs/device-results.md`; commit.
