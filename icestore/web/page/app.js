// The three tabs.

import { appsView } from "./apps.js";
import { api, state } from "./state.js";
import { deviceRows } from "./setup.js";
import { openStore, storeRoot, updateStore } from "./store.js";
import { showLog, startTask } from "./tasks.js";
import { button, el, fileButton, icon, notice, row, size } from "./ui.js";

const TABS = { store: "Store", apps: "My Apps", settings: "Settings" };
const views = {};
const view = document.getElementById("view");
const tabs = document.getElementById("tabs");
let tab = location.hash.slice(1) in TABS ? location.hash.slice(1) : "apps";
let drawn = "";

// `render(state)` returns the nodes of a tab.
export function registerView(name, render) {
  views[name] = render;
}

function select(name) {
  tab = name;
  history.replaceState(null, "", "#" + name);
  drawn = "";
  draw(state.now);
  view.focus();
  scrollTo(0, 0);
  if (name === "store") openStore();
}

function draw(now) {
  for (const b of tabs.children) {
    if (b.dataset.tab === tab) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  if (!now) return;
  if (tab === "store") {
    if (view.firstChild !== storeRoot) view.replaceChildren(storeRoot);
    updateStore(now);
    return;
  }
  // A running task changes the state several times a second; the tab is drawn again only for its own part.
  const { tasks, ...rest } = now;
  const key = tab + JSON.stringify(rest);
  if (key === drawn) return;
  drawn = key;
  view.replaceChildren(el("h1", {}, TABS[tab]), ...views[tab](now).filter(Boolean));
}

registerView("apps", appsView);

const accountRow = (a) => row(a.shown, a.current ? "New apps are signed with this one." : null,
  a.current && state.now.setup.some((s) => s.start === "team")
    ? button("Check team", () => startTask("team")) : null,
  a.current ? null : button("Use", async () => {
    await api("POST", `accounts/${a.id}/select`, {});
    await state.refresh();
  }, "plain"),
  button("Sign out", () => startTask(`accounts/${a.id}/remove`), "plain"));

function memoryToggle(now, name, label, description) {
  const input = el("input", {
    type: "checkbox", role: "switch", checked: now.memory_enhancements?.[name] === true, "aria-label": label,
    async change(event) {
      const toggle = event.currentTarget;
      toggle.disabled = true;
      try {
        await api("POST", `settings/memory/${name}`, { enabled: toggle.checked });
        await state.refresh();
      } catch (e) {
        toggle.checked = !toggle.checked;
        notice(e.message);
      } finally {
        toggle.disabled = false;
      }
    },
  });
  return row(label, description, input);
}

registerView("settings", (now) => [
  el("h2", {}, "Apple ID"),
  el("ul", { class: "rows" }, now.accounts.map(accountRow),
    row(now.accounts.length ? "Another Apple ID" : "Not signed in", now.accounts.length ? null :
      "Apple needs an Apple ID to sign apps. A free one is enough.", button("Sign in", () => startTask("signin"))),
    now.accounts.length ? row("Certificate", "Share it with another sideloading tool, so that neither replaces the other's.",
      button("Export", () => startTask("certificates/export"), "plain"),
      fileButton("Import", (file) => startTask("certificates/import", file))) : null),
  el("h2", {}, "This device"),
  deviceRows(now),
  now.native && el("p", { class: "soft" },
    "iOS decides when background refresh runs. It needs Wi-Fi and the loopback VPN. Check My Apps before expiry."),
  el("h2", {}, "Memory Enhancements"),
  el("ul", { class: "rows" },
    memoryToggle(now, "increased_memory", "Increased Memory Limit", "Allow supported apps to use more RAM."),
    memoryToggle(now, "extended_virtual_addressing", "Extended Virtual Addressing",
      "Allow apps to access a larger virtual memory address space.")),
  el("p", { class: "soft" },
    "These settings automatically apply to newly signed and installed IPAs. Previously installed apps must be re-signed and reinstalled or refreshed for changes to take effect."),
  el("h2", {}, "Anisette"),
  el("p", { class: "soft" }, "Apple wants proof that a sign-in comes from a real machine."),
  el("ul", { class: "rows" },
    row("Source", now.anisette.server || "This device", button("Change", () => startTask("anisette/source"), "plain")),
    row("Test Anisette", now.anisette.registered ? "This device is registered with Apple." :
      "Registers this device with Apple. No Apple ID is used.",
    button("Test", () => startTask("anisette/test")))),
  el("h2", {}, "Storage"),
  el("ul", { class: "rows" }, row("App files", size(now.apps.storage) + ". Icestore keeps them to sign apps again.",
    button("Clean up", () => startTask("storage/clean"), "plain"))),
  el("h2", {}, "Move"),
  el("ul", { class: "rows" }, row("Icestore's data", "Takes certificates, pairing and lists to another copy of Icestore, in a file with a password.",
    button("Save", () => startTask("transfer/export"), "plain"),
    fileButton("Open", (file) => startTask("transfer/import", file)))),
  el("h2", {}, "Help"),
  el("ul", { class: "rows" },
    row("Log", "Passwords, codes and addresses are left out.", button("Show", showLog, "plain")),
    row("Version", null, el("span", { class: "soft numbers" }, now.version))),
]);

for (const [name, label] of Object.entries(TABS)) {
  tabs.append(el("button", { type: "button", "data-tab": name, click: () => select(name) }, icon(name), label));
}
addEventListener("tab", (e) => select(e.detail));
draw(null);
state.subscribe(draw);
state.refresh().then(openStore); // also for the updates in My Apps
