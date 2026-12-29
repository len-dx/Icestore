# Live and device results

Test device: iPhone Air, iOS 27.0.1.

## Provisioning gate, 2026-12-29: passed

`tools/live/anisette.py`, one new invented machine per engine, no Apple ID.

| Engine | Registered | Two codes, 90 s apart |
|---|---|---|
| os-findmy-e's CoreADI runner under Unicorn | yes | same machine, different codes |
| Icestore, native on Windows | yes | same machine, different codes |

Whether Apple accepts these codes at sign-in is not tested; plan 3 does that.

| Call | Instructions | Native |
|---|---|---|
| begin | 4,205,966 | 0.15 s |
| end | 10,271,438 | 0.17 s |
| otp | 6,126,376 | 0.16 s |

`otp` as WebAssembly on the same PC (WSL, whole run including start; limit 2 s):

| wasm3 | Time | Memory |
|---|---|---|
| 0.5.0 | 1.53 to 1.59 s | 14.6 MB |
| 0.9.2 | 1.22 to 1.24 s | 13.2 MB |

`begin` and `end` were not timed in wasm3. By instruction count `end` should take under 3 s there.
Which wasm3 version a-Shell has, and the time on the phone, are for plan 2.

## a-Shell probe, 2026-12-29: the interpreter runs on the phone

iPhone Air, iOS 27.0.1, a-Shell 2.4.2 (the full app, not mini), Python 3.13.1+, cryptography 3.4.8.
Offline `status` call, 913,882 instructions, with CoreADI downloaded from Apple on the phone:

| Command | Files, `cwd=` | `--stdio` |
|---|---|---|
| `wasm3` | 0.22 s | 0.21 s |
| `wasmkit` | 0.22 s | 0.20 s |

`wasmkit run FILE` does not exist there. With 2 MB of input it did not return within the output
we got, so whether a time limit ends a stuck command in a-Shell is open. `wasm` was not reached.
Not tested yet: `otp` and registering on the phone, and a-Shell mini.

## End-to-end checklist — pending, no results claimed

Use a disposable test app with a visible saved value. Record versions, network,
elapsed time and errors without account details, pairing files or sign-in codes.

- [ ] Start the release archive in full a-Shell. Stop and reopen with `icestore`.
      Verify a stalled command times out and the page remains usable.
- [ ] After approval, test local registration, two codes, sign-in and 2FA.
      Verify sign-out, then sign in again. Check logs for private data.
- [ ] Check the Clash Mi profile handoff and file fallback. Pair on Wi-Fi,
      check Picture in Picture and import a pairing file on the same device.
- [ ] Install on Wi-Fi, save a value, refresh all and verify the value survives.
- [ ] Repeat install and refresh all with mobile data followed by Airplane Mode
      and the loopback VPN. Verify the saved value again.
- [ ] Close a-Shell after signing, reopen, resume and confirm a single install.
      Try a Shortcut refresh and check progress. Delete the test app.
- [ ] Check source import, cancellation of an external link and app updates.
      Test optional JIT and partner-app features only with compatible apps.
- [ ] Run macOS signature checks and the native simulator suite. Install the
      resulting IPA through a-Shell. Check the encrypted Move round trip,
      sign-in, Files import, local page recovery and notification permissions.
- [ ] Check native refresh on both networks, background expiration, reminders,
      self-refresh last, restart confirmation and recovery from a-Shell.
