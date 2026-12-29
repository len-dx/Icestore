# Live and device results

Test device: iPhone Air, iOS 27.0.1. Nothing has run on it yet.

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
