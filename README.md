# Icestore

Icestore signs and installs iOS apps on your own device. The a-Shell and native
versions share the same interface and Python core. This is an experimental
build. See [device results](docs/device-results.md) for what has actually run
on an iPhone. The native app still needs an Xcode build and simulator tests.

## Install with curl in a-Shell

Use the full **a-Shell** app on iOS 17.4 or later. Run this in a-Shell:

```sh
curl -fSL --max-time 60 -u len-dx -H 'Accept: application/vnd.github.raw+json' 'https://api.github.com/repos/len-dx/Icestore/contents/downloads/icestore.pyz?ref=main' -o ~/Documents/icestore.pyz && python3 ~/Documents/icestore.pyz
```

This repository is private. At curl's password prompt, enter a **GitHub
fine-grained personal access token** limited to this repository with **Contents:
Read-only**. Use your own GitHub username in place of `len-dx` if different.
Don't put the token in the command or use your Apple ID password.

**Without a token:** while signed into GitHub in Safari, open
[icestore.pyz](downloads/icestore.pyz), download the raw file and save it to
**Files → On My iPhone → a-Shell**. Run `python3 ~/Documents/icestore.pyz`.

Keep the window open. On subsequent launches, type `icestore`. Repeat the
install command to update. Automatic updates are disabled.

## First launch

The interpreter was tried on iOS 27.0.1 with a-Shell 2.4.2. Mini is untested.

1. Follow **My Apps**. Allow local network access. Set up a loopback VPN
   using the supplied Clash Mi profile or an existing compatible VPN. Only
   use a profile you trust. If opening the profile in Clash Mi fails, use
   **Save as a file** and import it in Clash Mi.
2. Pair on trusted Wi-Fi. On iOS 27 or later follow the prompts in Settings;
   earlier versions need a pairing file made on a computer for this device.
   Enable Developer Mode when required. Keep any pairing file private.
3. The default Anisette option downloads CoreADI from Apple and runs it
   locally. Choosing a remote provider instead sends requests to that provider.
   Sign in through the app with your own Apple ID. A separate test account is
   advisable. Apple controls certificate, app and registration limits; replacing
   a certificate can stop other apps from opening.
4. Choose an IPA you trust and are entitled to install, or add an HTTPS source
   in **Store**. Review the app and permissions before confirming. Signing
   doesn't establish that the app is safe. Some apps need capabilities your
   account cannot grant.

### Without Wi-Fi

After pairing, start with mobile data on. Icestore needs internet access to
download files and contact Apple. When prompted for the device step, turn on
Airplane Mode and keep the loopback VPN connected. Restore connectivity after
the operation. This flow still needs testing on a phone. Pairing itself needs
Wi-Fi unless you import an existing pairing file.

### Refresh and recovery

Check expiry in **My Apps**. Free provisioning is typically valid for seven
days. Keep the original IPAs: a changed certificate or expired app can require
a full reinstall. Native reminders and background refresh are best effort.
Background refresh needs Wi-Fi, the VPN and enough time granted by iOS.

In a-Shell, `icestore refresh --if-under 3` refreshes apps with less than
three days left. It can be used in a Shortcuts **Execute Long Command** action.
Open Icestore if a question needs answering. Use `icestore status`, `icestore log`
or `icestore stop` for troubleshooting. If iOS ends the app mid-install,
reopen it and check for an interrupted task before retrying.

If native Icestore expires, **leave it installed**. Open the a-Shell version,
use the same Apple ID, team and bundle identifier, and refresh its Icestore
entry or install the original `Icestore.ipa` over it. Verify the app and data
before deleting any backup. If it replaces itself during refresh, reopen it to
confirm the result.

## Data and removal

The a-Shell data folder is `~/Documents/.icestore`. The native app uses
`Application Support/Icestore`, excluded from backups. These contain account
sessions, signing keys, pairing records, Anisette state, app files, sources,
task progress and logs. Treat the whole folder as sensitive. The Apple ID
password isn't saved. Keep the local page address private and review logs
before sharing. Pairing notifications may display a code on the lock screen.

Use **Settings → Move → Save** to make a password-protected `.icebackup`.
Choose **Open** in the other copy on the same device, select what to import,
then sign in again. The file carries signing keys, pairing, apps' metadata
and sources. It omits sessions, Anisette identity, IPAs, custom icons and
added libraries. Keep the password separately. Exports are visible in Files.
The native app blocks sending a signing certificate through a LiveContainer URL.

To remove Icestore, sign out, stop the a-Shell process and remove only
`~/Documents/bin/icestore`, `~/Documents/.icestore` and saved copies of the
archive. Delete the native app, any unwanted installed apps, exported files
and the VPN profile separately. Local deletion doesn't revoke certificates
or remove Apple's registration records.

## Build from source

Use Python 3.13+ and Rust with `wasm32-wasip1` and `rust-src` installed.
In a virtual environment:

```sh
python -m pip install -e ".[dev]"
python -m playwright install webkit
python tools/build_adi.py
python -m pytest -q tests
python tools/build_release.py
```

The result is `dist/release/icestore.pyz`. When releasing an update, copy it
to `downloads/icestore.pyz` before committing. The manual [Native iOS workflow](.github/workflows/ios.yml)
contains the Apple Silicon Mac build steps: compile the Rust libraries, verify
and unpack BeeWare Python 3.14, stage resources, generate the project with
XcodeGen, run simulator tests, then package the unsigned device build as
`dist/release/Icestore.ipa`. It needs signing before installation. No Apple
account is needed to package it. See [NOTICE](NOTICE) and [LICENSE](LICENSE).
