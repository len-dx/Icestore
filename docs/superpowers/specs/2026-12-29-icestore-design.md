# Icestore design

Date: 2026-12-29. Status: draft, waiting for review.

## 1. What Icestore is

An app store and sideloader for iPhone and iPad, written from scratch. It signs apps with the user's own Apple ID, installs them on the same device, and renews them, without a computer (iOS 27 and later) and without Wi-Fi for the device step.

It ships in two forms that share one core:

- **Icestore for a-Shell** (first): a Python program inside a-Shell or a-Shell mini. It uses none of the three free app slots.
- **Icestore.ipa** (last): a native app that embeds the same core. It uses one slot.

### Goals

1. Works fully in a-Shell mini: Python 3.13, standard library, `cryptography` 3.4.8, nothing installed with pip.
2. Produces Anisette data on the device by default. No third-party server sees anything unless the user picks one.
3. Installs and refreshes on mobile data plus Airplane Mode, with no Wi-Fi.
4. Every byte-level protocol is testable on a desktop against a mock peer.
5. Contains no code copied from BariStore, SideStore, LiveContainer or AnisetteKit.

### Not goals

- Apps from the App Store, piracy features, or bypassing Apple's 3-app, 10-App-ID and 7-day limits.
- Running below iOS 17.4 (the device has no RemotePairing tunnel there).
- First version: Apple Watch and Apple TV installs, enterprise certificates, BariStore-style modules, translations beyond English, a built-in proxy. Section 9 lists them.

### What "without Wi-Fi" can and cannot mean

| Step | Needs |
|---|---|
| Sign-in, certificates, App IDs, profiles, downloads, the 7-day renewal | Internet; mobile data is enough |
| Install, renew profile on device, delete, JIT launch | The loopback VPN, plus Wi-Fi **or** Airplane Mode |
| Pairing in Settings (once, iOS 27+) | Wi-Fi joined |
| Pairing below iOS 27 | A pairing file made once on a computer |

On mobile data iOS accepts no new connection to its own device services. It does in Airplane Mode. So Icestore does everything with Apple first, then asks for Airplane Mode once.

## 2. Approaches considered

**A. Python core with an HTML page, a-Shell first, native shell later (chosen).** The only a-Shell runtimes with sockets are Python and Node, and a-Shell mini's Python has the cryptography the pairing needs. The same core later runs inside a native app.

**B. Native Swift app first.** Best interface, but nothing works in a-Shell, and there is no Mac here, so every change needs a cloud build and a manual sideload to test.

**C. Rust core compiled to WebAssembly for everything.** One fast core, but WebAssembly in a-Shell has no sockets, so Python would still own all networking.

### Anisette

| Option | Verdict |
|---|---|
| Android ADI under emulation (anisette-js, Anisette.py, SideStore's earlier route) | Rejected as default. Apple refuses many of these with `-80046`. |
| **macOS CoreADI under emulation** | **Default.** Reported by os-findmy-e to pass sign-in, 2FA, the Xcode token and `listTeams` on one test account, and by oda-fix on one real iPhone. Icestore has not verified this. |
| Remote V3 server | Fallback. Off until the user picks a server. |

To run macOS CoreADI, an x86-64 program, Icestore gets **its own small x86-64 interpreter in Rust**. Reasons over Unicorn: no GPL-2.0 code, no web page needed, a far smaller file, and the same source builds for a-Shell (WASI), desktop tests and iOS.

**Measured on 2026-12-29** (this PC, Unicorn, offline calls only): a session start runs 899,901 instructions; every later offline call runs 11,865 to 17,511; only 68 instruction types and 15,904 distinct addresses were executed. **Not measured:** successful provisioning and one-time-password calls, which need Apple's servers and may run more code. Plan 1 measures them before anything else is built on them.

## 3. Architecture

```
page (HTML/JS) ── loopback HTTP, random key ── web/ ── app.py
                                                        │
   ┌──────────┬───────────┬───────────┬───────────┬─────┴─────┐
 anisette/   apple/      sign/      device/     library/     host/
 CoreADI     sign-in     bundles    pairing     registry     a-Shell
 fetch, run  portal      Mach-O     tunnel      refresh      desktop
 provision               CMS        services    sources      native app
   │                                JIT         LiveContainer
 adi/ (Rust interpreter: wasm32-wasip1, desktop, iOS static library)
```

| Unit | Does | Knows nothing about |
|---|---|---|
| `icestore/core` | files, tasks, HTTP, crypto, DER, logging | Apple, devices |
| `icestore/host` | what the surrounding app offers: open a URL, clipboard, keep running, run the interpreter | everything else |
| `icestore/web` | loopback server, JSON API, page files | protocols |
| `icestore/anisette` | returns Anisette headers | Apple ID passwords |
| `icestore/apple` | sign-in, team, certificate, App IDs, profiles | the device |
| `icestore/sign` | IPA in, signed IPA out | network |
| `icestore/device` | pairing, route, tunnel, services, JIT | Apple ID |
| `icestore/library` | what is installed, refresh rules, sources, LiveContainer | wire formats |
| `icestore/app.py` | joins them into user tasks | |

Rules: modules import downward only (`app` → `library` → `apple`/`sign`/`device`/`anisette` → `core`). Every unit takes its network, clock and storage as arguments so tests can replace them.

### Anisette data flow

1. Download only bytes 184678769 to 188150363 of Apple's iTunes 12.8.3 image, check SHA-256, unpack, extract the x86-64 CoreADI, check SHA-256. Nothing of Apple's is bundled or re-hosted.
2. Each call starts a new interpreter process with files in, files out.
3. Between "begin provisioning" and "end provisioning" the interpreter saves its whole state to a file, so no process has to stay alive while Python talks to Apple.
4. The provisioned store is written to disk at once, readable by the app only.

### Tasks and interruption

iOS may stop the app at any moment. Each task writes its stage before starting it. After a restart, a finished signing is not repeated, and an install whose reply was lost is checked on the device before anything is sent again.

## 4. Features

**First release (plans 1 to 6):** on-device Anisette; Apple ID sign-in with trusted-device and SMS codes; several Apple IDs; team, device, certificate, App ID and profile handling; pairing from Settings; pairing-file import and export; install from a file or link; keep or drop extensions; one App ID for app and extensions; app groups; Increased Memory Limit; refresh one or all; sign again; delete; mobile-data flow; Shortcuts command; certificate export and import; updates of Icestore itself.

**Second release (plans 7 and 8):** AltStore-format sources, search, news, updates; JIT for ordinary apps, TXM apps and LiveContainer; LiveContainer install, certificate hand-over, "send to LiveContainer", launching an app inside it; pairing file handed to SideStore, StikDebug and LiveContainer; custom icon, name and App ID; added `.dylib` files.

**Third release (plan 9):** the native app, with notifications, share sheet and best-effort background refresh.

## 5. Security

- The password goes through SRP on the device and is never stored or logged.
- Tokens, signing keys, the pairing record and the Anisette store are files with mode 0600 under `~/Documents/.icestore`. iOS's app sandbox is their only other protection; anyone who can read a-Shell's Documents folder can read them. The setup screen says this.
- The page server listens on 127.0.0.1 only. It needs a random 128-bit key, checks `Host` and `Origin`, and refuses everything else, since other apps on the device can reach loopback.
- TLS is always verified. Apple's own root certificates are added for `gsa.apple.com`, never "verification off".
- Logs replace tokens, passwords, codes, e-mail addresses, device IDs and keys.
- Icestore never revokes a certificate without asking, as that stops apps signed by other tools.
- Updates are checked against an Ed25519 key built into the launcher.
- IPAs, sources and pairing files are untrusted input: path escapes, zip bombs, oversized fields and malformed Mach-O files are refused with a plain message.

## 6. Failure policy with Apple

Repeated attempts can lock an Apple ID or block an address, so limits are fixed:

| Apple's answer | Icestore does |
|---|---|
| HTTP 429 | Stops. Shows when to try again. No loop. |
| `-29002` / HTTP 433 (device ID already provisioned) | New identity, once |
| `-29004` (identity refused) | New identity, at most 3 per sign-in, then stops and offers a remote server |
| `-22421` / HTTP 434 | Resync, once, then repeats the request |
| `-22410` (model mismatch) | Stops: a bug in Icestore's headers |
| `-20970` (app identity missing) | Stops: a bug in Icestore's headers |
| Wrong password | Asks again; never retries by itself |

## 7. Testing

- Unit tests run on Windows, Linux and macOS with Python 3.13 and `cryptography` 3.4.8.
- The interpreter is compared with Unicorn, instruction by instruction, on CoreADI's offline calls and on random inputs. Unicorn is a development tool and is never shipped.
- Mock peers: an Apple sign-in and portal server, a pairing device, and a device tunnel with its services.
- A signed test IPA is checked with an independent tool in CI on macOS (`codesign --verify --deep --strict`).
- **Device gates** are marked in the plans. They need the user's iPhone, and nothing after a gate counts as working until it passes.
- **Account gates** use an Apple ID. A spare one is strongly recommended.

## 8. Licences and origin

Proposed licence: MIT. Protocol facts come from the MIT projects BariStore (`0063e230`), os-findmy-e (`374d838`, its last MIT commit used here), idevice, and their documentation, credited in `NOTICE`. SideStore, LiveContainer, StikDebug and AnisetteKit are AGPL, and Unicorn is GPL-2.0: some of their source was read during research, so implementers work from this design and the MIT references, and do not open those sources while writing Icestore.

Running Apple's CoreADI outside iTunes and imitating Apple's own client may break Apple's terms, and Apple can restrict an Apple ID. The setup screen tells the user before the first sign-in.

## 9. Later, not planned here

Apple Watch and Apple TV; enterprise `.p12` signing; extra languages; proxy setting; add-on modules; built-in loopback VPN (needs an entitlement free Apple IDs do not get).

## 10. Risks

| Risk | Effect | Answer |
|---|---|---|
| Provisioned CoreADI calls use far more code than measured | Too slow, or missing instructions | Plan 1 gate, before other work |
| Apple blocks this CoreADI version | On-device Anisette stops | Remote server fallback; provider interface allows a third engine |
| a-Shell's `wasm3` or `wasmkit` cannot read files from the working folder | Interpreter cannot get input | Plan 2 probe; fallback is stdin and stdout |
| a-Shell changes its web view | The page no longer hides or presents well | Plain `internalbrowser` always works; Icestore uses no private hooks at first |
| Loopback VPN app disappears | Device unreachable | Two documented choices: Clash Mi profile, LocalDevVPN |
| No Mac here | Native build cannot be tested locally | macOS CI; native app is last |

## 11. Decisions that need the user

1. Licence: MIT proposed.
2. A spare Apple ID for account gates.
3. Test iPhone model and iOS version. Pairing without a computer needs iOS 27.
4. Where releases live (GitHub account and repository name), needed at the end of plan 2.
