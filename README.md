# Icestore

Icestore signs and installs iOS apps on your own device. The a-Shell and native
versions share the same interface and Python core. This is an experimental
build. See [device results](docs/device-results.md) for what has actually run
on an iPhone. The native app still needs an Xcode build and simulator tests.

## Install with curl in a-Shell

Use the full **a-Shell** app on iOS 17.4 or later. Run each command separately.
First, download the file in a writable folder:

```sh
curl -fL --max-time 60 -o icestore.pyz https://raw.githubusercontent.com/len-dx/Icestore/main/downloads/icestore.pyz
```

Once the download finishes without errors, run this in the same folder:

```sh
python3 icestore.pyz
```

If curl says “No host part in the URL”, copy just the download command using
the code block's copy button. Keep `https://raw.githubusercontent.com` together.

**Manual install:** In Safari, download
[icestore.pyz](https://raw.githubusercontent.com/len-dx/Icestore/main/downloads/icestore.pyz) and save it to
**Files → On My iPhone → a-Shell**. Run `python3 ~/Documents/icestore.pyz`.

Keep the window open. On subsequent launches, type `icestore`. Repeat the
two commands to update. Automatic updates are disabled.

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

### Install defaults

Open **Settings → Install defaults → Edit defaults** to request more memory,
show documents in Files, or choose how to sign extensions for new apps.
Keeping extensions with one App ID saves registrations. Separate IDs let
extensions request their own capabilities. Removing extensions disables
features such as widgets.

**Request more memory** asks Apple for a higher memory limit and extended
virtual addressing when available. Check the install result to see what
Apple granted. You can override the defaults before installing. Refreshes
keep each app's choices. To change an existing app, open **My Apps → Manage
→ Change or install again** while its IPA is still saved.

### Signing and export in 0.2.0

- **More options** lets you remove individual extensions, change version,
  build and minimum iOS metadata, select background modes, edit selected
  Info.plist flags and omit optional entitlements. Lowering a minimum version
  cannot make missing system APIs available. Preview changes before signing.
- Save a named preset to reuse those choices across apps. Presets omit
  app-specific names, identifiers, icons, added libraries and credentials.
- **Settings → Dashboard** lists team registrations, certificate expiry,
  groups and managed profiles. Open it before choosing a registered App ID
  in the install form. Reusing an identifier can replace the existing app.
  The dashboard cannot count all active slots used by other installers.
- **Export signed IPA** saves a file without installing it. Apple account
  signing may still change registrations on the developer account.
- **Sign with P12** accepts your own certificate, password and matching
  provisioning profiles for the app and each retained extension. You can
  export without pairing or signing into Apple. Installation needs pairing.
  Supply the files again for renewal and individual updates. Keep the
  originals safe; Icestore doesn't save these credentials for future runs.

### Store and personalization

Add trusted HTTPS sources in **Store → Sources**, optionally from a TXT or
JSON list. Review addresses before adding them. Move sources up or down to
set priority. Exported lists may contain private links. Featured apps come
from source news; release activity counts versions published in the last
30 days. Neither is an endorsement. App pages have favorites, wishlists,
release notes, channel selection and an option to ignore a version.

**Settings → Preferences** controls the theme, accent, navigation language,
quick actions and source checks on launch or Store visits. Only navigation
labels are translated. Safe mode hides quick actions and local panels and
disables automatic source checks. Manual checks remain available.

To try a read-only panel, save the following as `today.json`, choose **Add
panel** in Settings and grant only the fields you want displayed:

```json
{"name":"Today","permissions":["expiry","updates","space"]}
```

Panels display local values in My Apps and cannot run scripts. To copy an IPA
to a particular LiveContainer installation, choose **Manage → Copy local IPA
to this instance**, then finish importing it inside LiveContainer. With
multiple managed copies, ambiguous launch links are disabled.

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

**Refresh expiring** uses the threshold in Preferences. Settings shows the
last 30 refresh runs and a Shortcuts setup guide. Use **Retry skipped** for
failed Apple account refreshes. P12 apps require manual renewal. Native
expiry reminders can be set to 48 and 12 hours before expiry, 24 hours, or off.
Signed self-updates require a release endpoint and public key; this build
uses the manual download instructions above.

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
On a-Shell and native iOS, use a password-protected export for manual
certificate import into LiveContainer.

**Manage → Back up documents** creates a separate encrypted `.icedocs` file.
Close the app first. Only accessible Documents files are included, up to
16 MiB and 4,000 entries. Restore requires the same app identifier and
password. It writes into a new `Restored-…` folder and checks the contents.
Move files into place yourself after verification. A failed restore can
leave a partial folder. App settings, private data, groups and keychain are
outside this backup.

**Keep reinstall copy** saves an IPA and install choices only. Removing an
app in iOS deletes its data. Verify an independent backup before removal.
Choose **Check removal** to move the entry to **Inactive**, then reactivate
or discard the saved copy there. Icestore does not uninstall apps automatically.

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

For the optional expiry widget, refresh Live Activity and Share extension,
use `ios/Extras.yml` as the XcodeGen spec instead of `ios/project.yml`.
Configure `ICE_GROUP` for a shared App Group, provision the app and both
extensions, and keep their separate App IDs. Open Icestore after sharing
an IPA to review it. The optional interface lock uses Face ID or a passcode;
it does not encrypt the data folder or prevent background refresh. The
native targets still need validation on macOS and iOS.
