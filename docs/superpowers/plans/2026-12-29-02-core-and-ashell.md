# Core and a-Shell Host Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `icestore` typed in a-Shell mini opens Icestore's page, runs tasks that survive a restart, and makes Anisette headers on the phone.

**Architecture:** A Python process serves a page and JSON API on loopback. Tasks run on threads and save their stage to disk. A `Host` object hides everything specific to a-Shell.

**Tech Stack:** Python 3.13 standard library, `cryptography` 3.4.8, plain HTML, CSS and JavaScript without a build step.

**Spec:** `docs/superpowers/specs/2026-12-29-icestore-design.md`, sections 3, 5, 7.

## Global Constraints

All of `2026-12-29-00-roadmap.md#global-constraints`, and:

- a-Shell facts: `$HOME` is read-only, Documents is writable; `~/Documents/bin` is on PATH; `subprocess` runs a-Shell's own commands; `internalbrowser URL` opens its web view; `openurl URL` opens another app; the web view reloads the page each time a-Shell returns to the front; dropped connections raise `BrokenPipeError` and `ConnectionResetError`.
- The page uses no external resource and works at 320 px width, with Dynamic Type and VoiceOver.

## Review Focus

1. iOS stops the process mid-write: the previous file stays readable. (Task 1)
2. Page reloads while a task asks a question: the question is shown again and can be answered once. (Tasks 3, 5)
3. Another app calls the loopback port without the key: refused, nothing leaks. (Task 4)
4. `icestore` started twice: the second opens the running one. (Task 6)
5. Phone storage full: a plain message, no damaged files. (Task 1)

---

### Task 1: Storage, log, crypto and shared types

**Files:** Create `icestore/core/{store,log,crypto,der,srp,types}.py`; tests `tests/core/test_{store,log,crypto,der,srp}.py`.

**Interfaces produced:**
- `Store(root: Path)`: `path(*parts) -> Path`, `read(name) -> bytes | None`, `write(name, data: bytes)`, `read_json(name, default)`, `write_json(name, value)`, `remove(name)`, `remove_tree(path: Path)`, `free_bytes() -> int`; `class StorageFull(Exception)`
- `log.line(text: str)`, `log.tail(n=500) -> list[str]`, `log.redact(text) -> str`, `log.secret(value: str)` registers a value to hide
- `crypto`: `hkdf_sha512(ikm, salt, info, length=32)`, `aes_cbc_decrypt(key, iv, data)`, `aes_cbc_encrypt(key, iv, data)`, `pkcs7_unpad(data)`, `aes_gcm_open(key, nonce, sealed, aad=b"")`, `chacha_seal(key, nonce, data, aad=b"")`, `chacha_open(...)`, `ed25519_public(seed)`, `ed25519_sign(seed, message)`, `ed25519_valid(public, signature, message) -> bool`, `x25519_pair() -> tuple[bytes, bytes]`, `x25519_shared(private, public)`, `rsa_new() -> RsaKey`, `rsa_load(der) -> RsaKey`; `RsaKey.der()`, `.public_pkcs1()`, `.spki()`, `.sign_sha256(data)`
- `der`: `seq(*items)`, `set_of(*items)`, `integer(n)`, `oid(text)`, `octets(b)`, `bits(b)`, `utf8(s)`, `printable(s)`, `null()`, `ctx(n, body, constructed=True)`, `parse(data) -> Node(tag, content, children, raw)`, `cert_info(der) -> CertInfo(serial: int, common_name, org_unit, issuer_der, not_before, not_after, spki)`; `class DerError(ValueError)`

- `srp.Group(n, g, hash_name, pad_g)`; `srp.GRANDSLAM` (RFC 5054 2048-bit, g=2, SHA-256, padded g), `srp.PAIRING` (3072-bit, g=5, SHA-512, unpadded g); `Client(group)`: `.public`, `.finish(user, salt, server_public, x) -> Keys(session, proof, server_proof, premaster)`; `Server(group, user, salt, x)`: `.public`, `.finish(client_public) -> Keys`; `x_plain(group, salt, secret)`, `x_user(group, salt, user, password)`
- `types.SigningIdentity(key: RsaKey, cert_der: bytes, chain: list[bytes], team_id: str, serial: str, machine_id: str)`; `types.BundleNeed(original: str, name: str, groups: list[str], increased_memory: bool)`. Plans 3, 4 and 6 share these

All crypto is reached only through `core.crypto`: plan 9 swaps its back end.

- [ ] **Step 1: Failing tests:** store: `test_write_is_atomic` (exception inside `os.replace` keeps the old file), `test_private_mode_0600` (skipped on Windows), `test_no_space_raises_StorageFull`, `test_damaged_json_returns_default_and_keeps_copy` (renamed `.damaged`), `test_path_outside_root_refused`, `test_remove_tree_does_not_follow_links`. Log: `test_redacts_registered_secret_email_and_long_base64`. Crypto: RFC vectors 5869-style for SHA-512, 8439, 7748, 8032, and `test_gcm_accepts_16_byte_nonce`. DER: `test_long_lengths`, `test_truncated_raises`, `test_depth_limit_32`, `test_cert_info_of_fixture`. SRP: both sides agree for both groups; `test_zero_public_value_refused`; RFC 5054 appendix B vector.
- [ ] **Step 2:** Implement, pass, commit `Add storage, log, crypto and shared types`.

### Task 2: HTTP client

**Files:** Create `icestore/core/net.py`; modify `icestore/core/websocket.py` and `icestore/anisette/midservice.py` to use it; test `tests/core/test_net.py` with a local TLS server.

**Interfaces produced:**
- `Client(user_agent: str)`; `.request(method, url, headers=None, body=None, timeout=30, limit=32 << 20) -> Response(status, headers, body)`; `.download(url, dest: Path, progress: Callable[[int, int | None], None], cancelled: Callable[[], bool], sha256: str | None = None, size: int | None = None) -> None`; `.range(url, first, last) -> bytes`
- `class NetError(Exception)` with `kind: Literal["offline","timeout","tls","refused","http","cancelled","mismatch"]`

Decisions: `http.client`, one context (system roots + the two Apple roots), at most 5 redirects, https only unless the host is loopback, credentials dropped when a redirect changes host. Downloads go to `<dest>.part` and resume with `Range` and `If-Range`; without an ETag or Last-Modified they start again.

- [ ] **Step 1: Failing tests:** `test_resumes_partial_download`, `test_changed_file_restarts`, `test_wrong_sha256_deletes_part`, `test_redirect_to_http_refused`, `test_auth_header_not_sent_to_other_host`, `test_untrusted_certificate_is_tls_error`, `test_body_over_limit_refused`, `test_cancel_keeps_part_file`.
- [ ] **Step 2:** Implement, pass, commit `Add HTTP client with resumable downloads`.

### Task 3: Tasks

**Files:** Create `icestore/core/tasks.py`; test `tests/core/test_tasks.py`.

**Interfaces produced:**
- `Tasks(store)`; `.start(kind: str, args: dict, run: Callable[[Task], object]) -> Task`; `.get(id)`, `.active()`, `.interrupted() -> list[dict]`
- `Task`: `id, kind, args, state ("running"|"asking"|"done"|"failed"|"cancelled"), stage, text, percent, question, result, error`; `.step(stage: str, text: str)` saves to disk first; `.progress(done, total)`; `.ask(Question) -> dict` blocks; `.answer(question_id, values) -> bool`; `.cancel()`; `.check()` raises `Cancelled`; `.keep: dict` saved with the stage
- `@dataclass Question: id, title, text, fields: list[Field], buttons: list[Button]`; `class UserError(Exception)` with `text` and `action`: shown as it is; any other exception shows "Something went wrong" plus the log button

Only one task that uses the device or Apple runs at a time; others wait in order. Answers holding a password or code are never written to disk.

- [ ] **Step 1: Failing tests:** `test_stage_is_on_disk_before_work_starts`, `test_question_survives_page_reload_and_takes_one_answer`, `test_password_answer_not_on_disk`, `test_cancel_wakes_question`, `test_interrupted_task_listed_after_restart`, `test_unknown_exception_hides_details`, `test_second_task_waits`.
- [ ] **Step 2:** Implement, pass, commit `Add resumable tasks`.

### Task 4: Server and API

**Files:** Create `icestore/web/{__init__,server,api}.py`; test `tests/web/test_server.py`.

**Interfaces produced:** `Server(api: Api, store).start() -> str` (returns the page URL `http://127.0.0.1:PORT/KEY/`); `Api.route(method, pattern)` decorator, handlers get `Request(params, query, json, body_file)` and return a value or `File(path, name, type)`; built-in `GET state`, `POST tasks/{id}/answer`, `POST tasks/{id}/cancel`, `GET log`.

`KEY` is `secrets.token_urlsafe(16)`, new at each start. Requests need the key in the path, `Host: 127.0.0.1:PORT`, and, for anything but GET, a matching `Origin`. JSON bodies up to 1 MiB; IPA uploads stream to a file. Headers: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, CSP `default-src 'self'; img-src 'self' data: blob:; media-src blob:; style-src 'self'; script-src 'self'`.

- [ ] **Step 1: Failing tests:** `test_wrong_key_404`, `test_other_host_header_403` (DNS rebinding), `test_cross_origin_post_403`, `test_binds_loopback_only`, `test_path_traversal_404`, `test_dropped_connection_does_not_print_traceback`, `test_upload_streams_to_disk` (10 MB, memory stays below 4 MB with `tracemalloc`), `test_state_has_no_secret` (state JSON contains none of the registered secrets).
- [ ] **Step 2:** Implement, pass, commit `Add loopback server`.

### Task 5: The page

**Files:** Create `icestore/web/page/{index.html,style.css,app.js,tasks.js,ui.js}`, `icon.svg`; test `tests/web/test_page.py` (Playwright on the PC, WebKit engine).

**UI:** three tabs: Store, My Apps, Settings; a task sheet above them. Load the `impeccable` skill before styling. Text is set with `textContent` only; `innerHTML` is not used anywhere.

**Interfaces produced (JS):** `api(method, path, body)`, `state.subscribe(fn)` (polls every second, 250 ms while a task runs), `openTask(id)`, `renderQuestion(q)`, `registerView(tab, renderFn)`.

- [ ] **Step 1: Failing tests:** `test_question_reappears_after_reload`, `test_no_horizontal_scroll_at_320px`, `test_source_text_is_never_html` (app name `<img src=x onerror=…>` shows as text), `test_keyboard_and_names` (every control has an accessible name), `test_server_gone_shows_restart_hint`, `test_no_innerHTML_in_sources`.
- [ ] **Step 2:** Implement, pass, commit `Add page shell`.

### Task 6: Hosts, start-up and Anisette wiring

**Files:** Create `icestore/host/{__init__,base,ashell,desktop}.py`, `icestore/app.py`, `icestore/__main__.py`; tests `tests/host/test_ashell.py`, `tests/test_app.py`.

**Interfaces produced:**
- `class Host(Protocol): name: str; data_dir: Path; def show_page(url); def open_url(url) -> bool; def copy(text); def interfaces() -> str; def adi_runner() -> Runner; def ios_version() -> tuple[int, ...] | None; def progress(done, total, text)`
- `host.detect() -> Host`
- `App(host)` holds `store, tasks, client, anisette`; `App.setup_state() -> dict` for the page
- Commands: `icestore`, `icestore status`, `icestore stop`, `icestore log`, `icestore probe`

Probe result (docs/device-results.md): `wasm3` and `wasmkit` both work with files and `cwd=`. Do not rely on `timeout=` to end a stuck command.

`AShellHost.adi_runner()` picks the first of `wasm3`, `wasmkit`, `wasm` that passes a `status` self-test, first in file mode, then with `--stdio`, and remembers it with the a-Shell version. `running.json` holds port, key and process ID; a second start checks it answers, then opens it.

- [ ] **Step 1: Failing tests** with a fake `subprocess`: `test_runner_falls_back_to_next_command`, `test_runner_falls_back_to_stdio`, `test_runner_choice_forgotten_on_new_ashell_version`, `test_second_start_opens_running_page`, `test_stale_running_file_is_ignored`, `test_url_with_spaces_or_quotes_is_encoded` (a-Shell splits arguments again), `test_first_run_downloads_coreadi_after_consent`.
- [ ] **Step 2:** Implement, pass, commit `Add hosts and start-up`.

### Task 7: Install and update

**Files:** Create `tools/build_release.py`, `launcher/icestore`, `launcher/install.sh`, `icestore/update.py`; tests `tests/test_release.py`, `tests/test_update.py`.

**Interfaces produced:** release files `icestore.pyz`, `icestore-adi.wasm`, `manifest.json` (`{"version","files":{name:{"sha256","size"}},"min_ios":"17.4"}`), `manifest.sig` (Ed25519). `update.check(client) -> Manifest | None`, `update.apply(manifest)`.

The launcher `~/Documents/bin/icestore` starts with `#!/usr/bin/env python3`, puts `.icestore/app/<version>/icestore.pyz` on `sys.path` and runs it. It holds the public key and falls back to the previous version when the new one fails before its page answers. The private key stays with the user, outside the repository.

- [ ] **Step 1: Failing tests:** `test_bad_signature_refused`, `test_older_version_refused`, `test_failed_start_rolls_back`, `test_build_is_reproducible` (two builds, same hashes), `test_install_script_does_not_change_directory`, `test_release_contains_no_apple_library`.
- [ ] **Step 2:** Implement, pass, commit `Add signed releases and launcher`.

### Task 8: DEVICE GATE: a-Shell mini

- [ ] **Step 1:** Serve the build on the local network with `python tools/serve_dev.py` and give the user one line to paste in a-Shell mini.
- [ ] **Step 2:** `icestore probe` prints Python and `cryptography` versions, which runner works in which mode, `status` time, free space and interface list, with addresses hidden. The user sends that text back.
- [ ] **Step 3:** The user opens the page, agrees to the CoreADI download, and taps **Test Anisette** (one identity, no Apple ID).
- [ ] **Step 4:** **Pass:** page works after leaving and returning; headers made in at most 5 seconds; a new value after 90 seconds. Record device, iOS, a-Shell version and numbers in `docs/device-results.md`; commit.
