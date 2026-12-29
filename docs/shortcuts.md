# Icestore in Shortcuts

Use a-Shell's actions in the Shortcuts app.

## Refresh all apps

1. **Clash Mi**: connect (or turn the loopback VPN on yourself).
2. **a-Shell, Execute Long Command**: `icestore refresh`
3. **Show Notification**: the result of step 2, for example `3 apps refreshed, valid for 7 days.`

Below iOS 27 there is no Execute Long Command. Use **Execute Command** and turn on
**Open the app to execute the commands**: without it iOS stops the command after about 10 seconds.

`icestore refresh --if-under 3` only refreshes apps that expire in less than 3 days, so it can run every day:
in Shortcuts, Automation, choose a time of day while you are on Wi-Fi.

## What to know

- On Wi-Fi nothing has to be done by hand. On mobile data the device refuses to talk to Icestore until
  Airplane Mode is on, so the command stops and says so. Open Icestore for that: it leads you through it.
- A command cannot ask questions. If Apple wants a new sign-in, open Icestore once.
- If Icestore is open, the command lets it do the work.
- The exit code is 0 when all apps were refreshed and 1 otherwise.
- `icestore install FILE` installs an app with the options it had before.
