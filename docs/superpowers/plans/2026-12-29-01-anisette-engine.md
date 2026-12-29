# Anisette Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce Anisette headers that Apple accepts, by running Apple's macOS CoreADI in our own x86-64 interpreter.

**Architecture:** A Rust library loads the Mach-O file, interprets its x86-64 code and answers its system calls from a virtual file system. A small program wraps it: `request.json` in, `response.json` out, one process per call. Python downloads CoreADI, drives the program and talks to Apple's provisioning service.

**Tech Stack:** Rust (desktop and `wasm32-wasip1`), Python 3.13, pytest; Unicorn and Capstone for comparison on the PC only.

**Spec:** `docs/superpowers/specs/2026-12-29-icestore-design.md`, sections 2, 3, 6.

## Global Constraints

All of `2026-12-29-00-roadmap.md#global-constraints`, and:

- CoreADI URL `https://secure-appldnld.apple.com/itunes12/041-56365-20210413-79A5AC6D-6B0A-46EC-B399-5A381183E3BE/iTunes12.8.3.dmg`; bytes 184678769-188150363 (3471595 bytes), SHA-256 `8a6c068c95036326eb2d2885fa60912ed0f7229d0939ae92934a70a3bb6cf025`.
- Extracted x86-64 slice: 1676560 bytes, SHA-256 `2eafc3c79c7f41a8afbfbeaaf23ee5dab5ad5bda55ec8e54dbc0ddf1d20ce630`; dispatcher `_vdfut768ig` at `0x979A0`.
- The clock is always the real one. Apple refuses one-time passwords from a frozen clock after about a minute.
- `adi.pb` is never put back into the virtual file system; `adi-*.pb` files are.
- Account number (dsID) is `-2` everywhere.

## Review Focus

1. Program stopped between Apple's "finish" answer and saving the store: next start must detect "not provisioned" and use a new identity, not repeat the old device ID. (Task 7)
2. An instruction we did not implement: a clear error with address and bytes, never a wrong result. (Task 3)
3. Download cut off or altered on the way: refused, nothing written. (Task 1)
4. Device clock wrong by more than a minute: say so instead of blaming Apple. (Task 7)
5. Two tasks asking for headers at once: one provisioning, both get headers. (Task 7)

---

### Task 1: Project and CoreADI download

**Files:** Create `pyproject.toml`, `.gitignore`, `LICENSE`, `NOTICE`, `icestore/__init__.py`, `icestore/anisette/__init__.py`, `icestore/anisette/coreadi.py`; test `tests/anisette/test_coreadi.py`.

**Interfaces produced:**
- `extract(payload: bytes) -> bytes` (raises `CoreAdiError`)
- `ensure(folder: Path, fetch: Callable[[str, int, int], bytes]) -> Path` returns the path of a verified file named `CoreADI-4.19-x86_64`; `fetch(url, first, last)` returns a byte range
- `class CoreAdiError(Exception)`; constants `URL`, `FIRST`, `LAST`, `PAYLOAD_SHA256`, `LIBRARY_SHA256`, `DISPATCH`

- [ ] **Step 1:** `git init`; write project files. `.gitignore` includes `.local/`, `target/`, `*.pb`, `__pycache__/`. Dev extras: `pytest`, `cryptography==3.4.8`, `unicorn`, `capstone`.
- [ ] **Step 2: Failing tests.** Build a tiny gzip'd odc-cpio archive in the test (header magic `070707`, name size at offset 59 length 6, file size at 65 length 11) holding a fat Mach-O (big-endian magic `0xCAFEBABE`, x86-64 CPU type `0x01000007`).

```python
def test_extracts_the_x86_64_slice(make_payload):
    assert coreadi.extract(make_payload(b"INTEL")) == b"INTEL"

def test_rejects_wrong_payload_and_writes_nothing(tmp_path):
    with pytest.raises(coreadi.CoreAdiError, match="download"):
        coreadi.ensure(tmp_path, lambda url, a, b: b"x" * (b - a + 1))
    assert list(tmp_path.iterdir()) == []

def test_short_download_is_refused(tmp_path):
    with pytest.raises(coreadi.CoreAdiError, match="incomplete"):
        coreadi.ensure(tmp_path, lambda url, a, b: b"x")

def test_archive_size_field_beyond_end_is_refused(make_payload): ...  # truncated member -> CoreAdiError
def test_existing_good_file_is_not_downloaded_again(tmp_path, monkeypatch): ...  # fetch must not be called
def test_existing_damaged_file_is_replaced(tmp_path, monkeypatch): ...
```

- [ ] **Step 3:** Run `pytest tests/anisette/test_coreadi.py`; expect import failure.
- [ ] **Step 4:** Implement. The member wanted ends with `CoreADI.framework/Versions/A/CoreADI`. Cap decompressed size at 64 MiB. Write to a temporary name, then `os.replace`.
- [ ] **Step 5:** Tests pass. Then `tools/live/fetch_coreadi.py` downloads into `.local/`; expect the two hashes above.
- [ ] **Step 6:** Commit `Add CoreADI download with pinned hashes`.

### Task 2: Mach-O loader and memory

**Files:** Create `adi/Cargo.toml`, `adi/core/src/{lib,memory,macho}.rs`; tests in the same files and `adi/core/tests/load.rs`.

**Interfaces produced:**
- `Memory::new() -> Memory`; `map(start: u64, len: u64) -> Result<(), Fault>`; `read(&self, a: u64, out: &mut [u8]) -> Result<(), Fault>`; `write(&mut self, a: u64, data: &[u8]) -> Result<(), Fault>`; typed `r8/r16/r32/r64/r128`, `w8..w128`
- `struct Fault { address: u64, write: bool }`
- `macho::Image::parse(&[u8]) -> Result<Image, LoadError>` with `segments`, `binds: Vec<Bind { address: u64, symbol: String, addend: i64 }>`
- `macho::load(image: &Image, bytes: &[u8], mem: &mut Memory, resolve: &mut dyn FnMut(&str) -> u64) -> Result<(), LoadError>`

Decisions: 4 KiB pages in a hash map with a one-entry cache; image loads at its literal addresses (preferred base 0, no slide); bind value is `target + addend`, wrapping. Bind opcodes: ordinary, weak and lazy lists from `LC_DYLD_INFO_ONLY`.

- [ ] **Step 1: Failing tests:** `read_across_page_boundary`, `write_to_unmapped_reports_address`, `overlapping_map_is_refused`, `bind_adds_addend_wrapping`, `rejects_segment_past_end_of_file`, `rejects_bind_opcode_stream_without_end`.
- [ ] **Step 2:** `cargo test -p adi-core`; expect failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass. `load.rs` is `#[ignore]` unless `ICESTORE_COREADI` names the real file; with it, the first 16 bytes at `0x979A0` in memory equal the file's.
- [ ] **Step 5:** Commit `Add Mach-O loader and paged memory`.

### Task 3: The interpreter

**Files:** Create `adi/core/src/{cpu,decode,exec,sse}.rs`; `tools/dev/fuzz_insns.py`; `adi/core/tests/vectors.rs`, `adi/core/tests/vectors.bin`.

**Interfaces produced:**
- `Cpu { pub gpr: [u64; 16], pub rip: u64, pub flags: u64, pub xmm: [u128; 16], pub executed: u64 }`
- `Cpu::step(&mut self, mem: &mut Memory) -> Result<(), Stop>`
- `enum Stop { Fault(Fault), Unsupported { rip: u64, bytes: [u8; 15] }, DivideError { rip: u64 }, Limit }`

**Must cover (seen running):** `adc add and call cdqe cmovCC cmp dec div imul inc jCC jmp lea mov movabs movd movdqa movdqu movsx movsxd movzx mul neg nop not or packuswb paddd pand pmuludq pop pshufd psubd punpckhbw punpckhwd punpcklbw punpckldq punpcklwd push pxor rdtsc ret sar setCC shl shr sub test xor`, for all operand sizes, all 16 conditions, and every ModRM/SIB form.

**Also cover (in the file's code, may run after provisioning):** `xchg rol ror sbb cwde cdq cqo idiv leave shld shrd bt movq movaps movups pinsrw por psrld psrlq pslld psllq pshufb punpckhdq punpcklqdq punpckhqdq pcmpgtd psrlw psrldq pslldq xorps movsb stosb` with `rep`. Anything else returns `Unsupported`.

`rdtsc` returns `executed`. Decoded blocks are cached by address and dropped when a write hits their page.

- [ ] **Step 1:** `fuzz_insns.py` assembles each mnemonic and operand form as bytes, runs it in Unicorn with random registers, flags and a 4 KiB data page (seed 1), and writes `vectors.bin`: code, state before, state after, and a mask of flags the Intel manual leaves undefined. At least 200 cases per form.
- [ ] **Step 2: Failing tests:** `all_vectors_match` (ignores masked flags), `unknown_opcode_reports_rip_and_bytes`, `divide_by_zero_stops`, `writing_32_bit_register_clears_upper_half`, `shift_by_zero_keeps_flags`, `self_modified_code_is_decoded_again`.
- [ ] **Step 3:** `cargo test -p adi-core`; expect failure.
- [ ] **Step 4:** Implement until all vectors match.
- [ ] **Step 5:** Commit `Add x86-64 interpreter checked against Unicorn`.

### Task 4: Virtual macOS and the ADI calls

**Files:** Create `adi/core/src/{system,adi,session}.rs`; `adi/core/tests/offline.rs`; `tools/dev/trace_compare.py`.

**Interfaces produced:**
- `struct Host { pub now_us: u64, pub host_uuid: [u8; 16], pub entropy: Vec<u8>, pub files: BTreeMap<String, Vec<u8>> }`
- `Session::start(library: &[u8], host: Host) -> Result<Session, Error>` (runs `Initialize`)
- `Session::{is_provisioned(i64)->i32, begin(i64,&[u8])->Result<Begin,Error>, end(u32,&[u8],&[u8])->i32, destroy(u32)->i32, otp(i64)->Result<Otp,Error>, sync(i64,&[u8])->Result<Sync,Error>, set_routing(i64,u64)->i32, routing(i64)->Result<u64,Error>}`
- `Begin { cpim: Vec<u8>, session: u32 }`, `Otp { mid, otp }`, `Sync { mid, srm }`; `Error::Adi(i32)` holds Apple's code
- `Session::save(&self) -> Vec<u8>`, `Session::load(library: &[u8], saved: &[u8], now_us: u64) -> Result<Session, Error>`

**Call format.** `_vdfut768ig(code: u32, params: *Params) -> i32`. `Params { u64 payload; u32 input_size; u32 output_size = 4; u32 flags = 0 }`, little-endian. Payload: big-endian `u32 1`, `u32 1`, then the message; at least 0x800 bytes long. Afterwards payload bytes 0..4 hold the result as big-endian `i32`. Message integers are big-endian, pointers are 8-byte addresses inside the emulated machine:

| Call | Code | Message |
|---|---|---|
| Initialize | `0x12DB31C5` | empty |
| IsMachineProvisioned | `0xB0EDA7AF` | dsid i64 |
| ProvisioningStart | `0x716BD86C` | dsid i64, spim ptr, spim len u32, &cpim ptr, &cpim len, &session |
| ProvisioningEnd | `0x0B2B3196` | session u32, ptm ptr, ptm len u32, tk ptr, tk len u32 |
| SessionDestroy | `0x55A637C0` | session u32 |
| SetIDMSRouting | `0x632B8D6E` | dsid i64, routing u64 |
| GetIDMSRouting | `0x85FE63B0` | dsid i64, &routing u64 |
| Synchronize | `0xA54951EC` | dsid i64, sim ptr, sim len u32, &mid ptr, &mid len, &srm ptr, &srm len |
| RequestOTP | `0xCFE0B46A` | dsid i64, &mid ptr, &mid len, &otp ptr, &otp len |

**System functions** (behaviour in os-findmy-e `tools/machoadi/stubs.py`): `open close read write lstat fstat statfs mkdir unlink chmod fchmod fcntl ftruncate lockf getenv gettimeofday gethostuuid __error getuid umask arc4random arc4random_buf malloc free pthread_rwlock_*`, `CFURL*`, `CFError*`, `CFRelease`, `CSBackup*`, `CFFileSecuritySetMode`, `NSVersionOfRunTimeLibrary`, `notify_post`, `objc_msgSend` (`processInfo`, `operatingSystem`, `isOperatingSystemAtLeastVersion:`). Unlike the reference, `arc4random*` uses `Host.entropy` and running out is an error. An unknown import that is called is an error naming it. The store lives in `/Users/Shared/adi`.

- [ ] **Step 1: Failing tests** (need the real file, skipped without `ICESTORE_COREADI`):

```rust
#[test] fn fresh_machine_answers_like_the_reference() {
    let mut s = start_fresh();
    assert_eq!(s.is_provisioned(-2), -45061);
    assert_eq!(s.otp(-2).unwrap_err().code(), Some(-45061));
    assert_eq!(s.begin(-2, &[]).unwrap_err().code(), Some(-45032));
    assert_eq!(s.begin(-2, &junk512()).unwrap_err().code(), Some(-45031));
    assert_eq!(s.sync(-2, &[0; 36]).unwrap_err().code(), Some(-45061));
    assert_eq!(s.set_routing(-2, 17106176), -45025);
}
#[test] fn saved_and_loaded_session_gives_the_same_answers() { /* same calls after save/load */ }
#[test] fn uses_the_given_clock() { /* gettimeofday returns now_us */ }
#[test] fn entropy_running_out_is_an_error() {}
```

`junk512()` is bytes 0..=255 twice.

- [ ] **Step 2:** Run; expect failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `trace_compare.py` runs the same offline calls with the same clock and entropy in Unicorn and in our build with a `trace` feature that prints a hash of all registers every 1,000 instructions. Expected: every hash equal, first difference reported by address if not. `Initialize` count within 1% of 899,901.
- [ ] **Step 5:** Commit `Run CoreADI offline calls in our interpreter`.

### Task 5: The program

**Files:** Create `adi/cli/src/main.rs`, `tools/build_adi.py`; test `tests/anisette/test_program.py`.

**Interfaces produced:** program `icestore-adi`, no arguments, works in the current folder. Reads `coreadi.bin`, `request.json`, and `session.bin` for `end`/`destroy`; writes `response.json`, and `session.bin` for `begin`.

```json
{"op": "begin", "now_us": 0, "host_uuid": "32 hex", "entropy": "base64, 4096 bytes",
 "store": {"adi-000001F5.pb": "base64"}, "spim": "base64"}
{"ok": true, "ret": 0, "cpim": "base64", "session": 1, "store": {}, "instructions": 0}
{"ok": false, "error": {"kind": "adi|unsupported|fault|input", "code": -45061, "detail": "text"}}
```

`op` is `begin`, `end` (`session`, `ptm`, `tk`, `routing`; also calls SetIDMSRouting), `destroy`, `otp` (also returns `routing`), `sync` (`sim`), `status`. With `--stdio` it reads one JSON object that also holds `library` and `saved` as base64 from stdin and writes one to stdout: the fallback for plan 2.

- [ ] **Step 1: Failing tests:** `test_status_on_fresh_store`, `test_bad_json_is_kind_input`, `test_wrong_library_hash_is_kind_input`, `test_adi_error_carries_code`, `test_stdio_matches_file_mode`.
- [ ] **Step 2:** Implement; exit code is 0 whenever `response.json` was written.
- [ ] **Step 3:** `python tools/build_adi.py` builds desktop and `wasm32-wasip1` (`opt-level=3`, `lto`, `panic="abort"`, stripped) and prints size and SHA-256. Run the same tests on the WASI build with Node's `node:wasi`. Expected: same results; file under 1 MB. Also run `status` with `wasm3`, built from its MIT source in WSL. If `wasm3` rejects a newer WebAssembly feature, build with `-C target-cpu=mvp` and a rebuilt standard library.
- [ ] **Step 4:** Commit `Add icestore-adi program for desktop and WASI`.

### Task 6: Python engine and Apple's provisioning service

**Files:** Create `icestore/anisette/engine.py`, `icestore/anisette/midservice.py`, `icestore/anisette/certs/` (Apple Root CA and Root CA G3, from `https://www.apple.com/certificateauthority/`); tests `tests/anisette/test_engine.py`, `test_midservice.py`, `tests/mock/midservice.py`.

**Interfaces produced:**
- `class Runner(Protocol): def run(self, folder: Path, timeout: float) -> None`; `ProgramRunner(argv: list[str])`
- `class AdiError(Exception)` with `code: int | None`, `kind: str`
- `Engine(runner, library: Path, work: Path)`: `begin(m: Machine, spim) -> tuple[bytes, int]`, `end(m, session, ptm, tk, routing) -> None`, `destroy(m, session) -> None`, `otp(m) -> Otp(mid, otp, routing)`, `sync(m, sim) -> tuple[bytes, bytes]`, `provisioned(m) -> bool`
- `@dataclass Machine: device_id, local_user, host_uuid, serial, model, client_info, user_agent, store: dict[str, bytes], provisioned_at: float`; `Machine.new() -> Machine`, `to_json()`, `from_json()`
- `MidService(send: Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]])`: `lookup() -> dict[str, str]`, `start(m) -> bytes`, `finish(m, cpim) -> Finish(ptm, tk, routing)`, `sync(m, mid, srm, routing) -> None`; `class AppleRefused(Exception)` with `http: int`, `code: int`, `server_time: float | None`

**Values.** Lookup `https://gsa.apple.com/grandslam/GsService2/lookup`; use its `midStartProvisioning`, `midFinishProvisioning`, `midSyncMachine`. Client info `<MacBookPro13,2> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>`, user agent `akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0`. Headers as in os-findmy-e `gsa.py`: `Content-Type: application/x-www-form-urlencoded`, `X-Mme-Device-Id`, `X-MMe-Client-Info`, `X-Apple-I-MD-LU`, `X-Apple-Client-App-Name: Setup`, `X-Apple-I-SRL-NO`, `X-Apple-I-Client-Time`. Body: XML plist `{"Header": {}, "Request": {...}}`. Device ID `00006000-` + 16 upper hex; serial `C02` + 9 characters from `0123456789ABCDEFGHJKLMNPQRSTUVWXYZ`.

- [ ] **Step 1: Failing tests:** `test_engine_sends_real_time_each_call` (two calls, different `now_us`), `test_adi_pb_is_dropped_from_store`, `test_work_folder_is_emptied_after_error`, `test_finish_parses_ptm_tk_rinfo`, `test_http_433_and_minus_29002_become_AppleRefused`, `test_429_is_not_retried` (mock counts one request), `test_client_info_never_says_macOS_semicolon`.
- [ ] **Step 2:** Implement; TLS context is system roots plus the two Apple roots.
- [ ] **Step 3:** Tests pass; commit `Add Anisette engine and provisioning client`.

### Task 7: Provider

**Files:** Create `icestore/anisette/provider.py`; test `tests/anisette/test_provider.py`.

**Interfaces produced:**
- `@dataclass Headers: machine_id: str, otp: str, routing: int, device_id: str, local_user: str, client_info: str, user_agent: str, serial: str, time: str`; methods `http() -> dict[str, str]`, `cpd() -> dict` (adds `bootstrap: True, icscrec: True, loc: "en_US", pbe: False, prkgen: True, svct: "iCloud"`)
- `class Provider(Protocol): def headers(self) -> Headers; def resync(self, sim: bytes) -> Headers; def new_identity(self) -> None`
- `LocalProvider(engine, service, load: Callable[[], bytes | None], save: Callable[[bytes], None], now=time.time)`
- `class AnisetteError(Exception)` with `reason: Literal["throttled","refused","clock","unsupported","network"]`

- [ ] **Step 1: Failing tests**

```python
def test_provisions_once_for_parallel_callers(provider, service): ...        # 8 threads -> service.finish called once
def test_store_is_saved_right_after_end(provider, saved, engine): ...        # save called before otp
def test_killed_before_save_uses_new_device_id(...): ...                     # second provider: different device_id
def test_failed_finish_destroys_session(engine, service): ...
def test_29002_gets_one_new_identity_then_gives_up(...): ...                 # finish called twice, reason "refused"
def test_429_is_throttled_without_new_identity(...): ...
def test_clock_off_by_more_than_60_s_is_reason_clock(...): ...               # server_time from Apple's Date header
def test_resync_sends_mid_and_srm_and_saves_store(...): ...
def test_headers_do_not_appear_in_repr(): ...
```

- [ ] **Step 2:** Implement: one lock around everything; the identity is saved with `pending: true` before `begin`, and a pending identity found at start is discarded.
- [ ] **Step 3:** Tests pass; commit `Add on-device Anisette provider`.

### Task 8: Remote server fallback

**Files:** Create `icestore/anisette/remote.py`, `icestore/core/__init__.py`, `icestore/core/websocket.py`; tests `tests/anisette/test_remote.py`, `tests/core/test_websocket.py`.

**Interfaces produced:** `RemoteProvider(url: str, service: MidService, load, save)` implementing `Provider`; `WebSocket.connect(url, timeout, context=None)`, `.receive() -> str | None`, `.send(text: str)`, `.close()`.

V3 protocol: `GET /v3/client_info`; `wss://…/v3/provisioning_session` sends `result` = `GiveIdentifier` → `{"identifier": b64 16 bytes}`, `GiveStartProvisioningData` → `{"spim"}`, `GiveEndProvisioningData` (has `cpim`) → `{"ptm","tk"}`, `ProvisioningSuccess` (has `adi_pb`); then `POST /v3/get_headers` with `{"identifier","adi_pb"}`. Device ID is the identifier as an upper-case UUID; local user is its SHA-256 in upper hex.

- [ ] **Step 1: Failing tests:** `test_full_provisioning_against_mock`, `test_http_url_is_refused_except_private_addresses`, `test_oversized_frame_is_refused` (limit 1 MiB), `test_server_error_has_readable_reason`, `test_fragmented_and_ping_frames`.
- [ ] **Step 2:** Implement, pass, commit `Add remote Anisette fallback`.

### Task 9: NETWORK GATE: Apple accepts it

**Files:** Create `tools/live/anisette.py`, `docs/device-results.md`.

This contacts Apple without an Apple ID and registers one invented machine. **Ask the user before the first run.**

- [ ] **Step 1:** `python tools/live/anisette.py --engine unicorn` runs the flow with the os-findmy-e reference under Unicorn, printing only lengths, codes, instruction counts and times. This separates "Apple refuses" from "our interpreter is wrong".
- [ ] **Step 2:** The same with `--engine icestore` and a new identity. Expected: provisioned, then two `otp` calls at least 90 seconds apart return different values.
- [ ] **Step 3:** Record instruction counts for `begin`, `end` and `otp`. On `Unsupported`, add the instruction and its vectors to task 3 and run again with a new identity. At most 5 identities a day; stop at the first 429.
- [ ] **Step 4:** Time the WASI build. **Pass:** `otp` at most 2 seconds on this PC with `wasm3`, which leaves room for a slower phone (limit there: 5 seconds, plan 2).
- [ ] **Step 5:** Write results to `docs/device-results.md`; commit `Record provisioning gate`.

**If the gate fails:** stop and show the user the result. Choices: Unicorn compiled to WebAssembly (GPL-2.0 consequences), or remote servers only.
