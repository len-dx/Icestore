// The three tabs.

import { appsView } from "./apps.js";
import { api, state } from "./state.js";
import { deviceRows } from "./setup.js";
import { openStore, storeRoot, updateStore } from "./store.js";
import { closeSheet, showLog, showSheet, startTask } from "./tasks.js";
import { button, el, fileButton, icon, row, size } from "./ui.js";

const TABS = { store: "Store", apps: "My Apps", settings: "Settings" };
const NAV = { es: ["Tienda", "Mis apps", "Ajustes"], de: ["Store", "Meine Apps", "Einstellungen"],
  fr: ["Boutique", "Mes apps", "Réglages"] };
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
  const names = NAV[now.apps.preferences?.language] || Object.values(TABS);
  for (const [i, node] of [...tabs.children].entries()) {
    if (node.lastChild.textContent !== names[i]) node.lastChild.textContent = names[i];
  }
  document.documentElement.dataset.theme = now.apps.preferences?.theme || "system";
  document.documentElement.dataset.accent = now.apps.preferences?.accent || "blue";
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
  view.replaceChildren(el("h1", {}, names[Object.keys(TABS).indexOf(tab)]), ...views[tab](now).filter(Boolean));
  const pref = now.apps.preferences;
  if (tab === "apps" && pref?.safe !== "1" && pref?.modules) {
    view.append(el("div", { class: "actions" },
      ["diagnostics", "both"].includes(pref.modules) ? button("Check network", () => startTask("diagnostics"), "plain") : null,
      ["storage", "both"].includes(pref.modules) ? button("Inspect storage", storage, "plain") : null));
  }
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

async function storage() {
  const info = await api("GET", "storage");
  showSheet("Storage & profiles", el("p", {}, `${size(info.free)} free. Shared files count toward each app.`),
    ...info.apps.map((app) => el("details", {}, el("summary", {}, `${app.name} · ${size(app.size)}`),
      app.profiles.map((p) => el("p", { class: "text" }, [p.id, p.expires && new Date(p.expires * 1000).toLocaleDateString(),
        ...p.keys].filter(Boolean).join("\n"))))),
    button("Close", closeSheet));
}

function historySheet(entries) {
  showSheet("Refresh history", ...entries.map((item) => el("p", {},
    `${new Date(item.time * 1000).toLocaleString()} · ${item.done} refreshed · ${item.failed} skipped`)),
    button("Close", closeSheet));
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
  el("h2", {}, "Management"),
  el("ul", { class: "rows" },
    row("Developer account", "App IDs, certificates, devices, groups and profiles.",
      button("Dashboard", () => startTask("developer"), "plain")),
    row("Appearance & refresh", `Refresh expiring checks the next ${now.apps.preferences?.days || 3} days.`,
      button("Preferences", () => startTask("preferences"), "plain")),
    row("Local panels", "Choose which information each JSON panel can display. Safe mode hides panels.",
      fileButton("Add panel", file => startTask("panels", file))),
    ...(now.apps.panel_names || []).map(name => row(name, "My Apps panel", button("Remove", async () => {
      await api("POST", "panels/remove", { name });
      await state.refresh();
    }, "plain"))),
    row("Shortcuts", now.native ? "Choose Refresh expiring apps in Shortcuts." : "Create a scheduled refresh in a-Shell.",
      now.native ? null : button("Set up shortcut", () => shortcut(now.apps.preferences?.days || "3"), "plain")),
    now.apps.history?.length ? row("Recent refreshes", "Last 30 runs on this device.",
      button("History", () => historySheet(now.apps.history), "plain")) : null),
  now.native && el("p", { class: "soft" },
    "iOS decides when background refresh runs. It needs Wi-Fi and the loopback VPN. Check My Apps before expiry."),
  el("h2", {}, "Install defaults"),
  el("ul", { class: "rows" }, row("New apps", [
    now.apps.defaults?.increased_memory ? "Request more memory" : "Standard memory",
    now.apps.defaults?.extensions === "drop" ? "Remove extensions" :
      now.apps.defaults?.single_app_id === false ? "Separate App IDs" : "Keep extensions with one App ID",
    now.apps.defaults?.file_sharing ? "Show documents in Files" : null,
  ].filter(Boolean).join(" · "), button("Edit defaults", () => startTask("install/defaults"), "plain"))),
  el("h2", {}, "Anisette"),
  el("p", { class: "soft" }, "Apple wants proof that a sign-in comes from a real machine."),
  el("ul", { class: "rows" },
    row("Source", now.anisette.server || "This device", button("Change", () => startTask("anisette/source"), "plain")),
    row("Test Anisette", now.anisette.registered ? "This device is registered with Apple." :
      "Registers this device with Apple. No Apple ID is used.",
    button("Test", () => startTask("anisette/test")),
    button("Reset", () => startTask("anisette/reset"), "danger"))),
  el("h2", {}, "Storage"),
  el("ul", { class: "rows" }, row("App files", size(now.apps.storage) + ". Icestore keeps them to sign apps again.",
    button("Inspect", storage, "plain"), button("Clean up", () => startTask("storage/clean"), "plain"))),
  el("h2", {}, "Move"),
  el("ul", { class: "rows" }, row("Icestore's data", "Takes certificates, pairing and lists to another copy of Icestore, in a file with a password.",
    button("Save", () => startTask("transfer/export"), "plain"),
    fileButton("Open", (file) => startTask("transfer/import", file)))),
  el("h2", {}, "Help"),
  el("ul", { class: "rows" },
    row("Log", "Passwords, codes and addresses are left out.", button("Show", showLog, "plain")),
    row("Network & diagnostics", "Check VPN status and export a limited diagnostic log.",
      button("Check", () => startTask("diagnostics"), "plain")),
    row("Report an issue", "Review any attachments for personal information first.",
      el("a", { href: "https://github.com/len-dx/Icestore/issues/new", target: "_blank", rel: "noopener noreferrer" }, "GitHub")),
    row("Version", null, el("span", { class: "soft numbers" }, now.version),
      now.can_update ? button("Check for updates", () => startTask("self-update"), "plain") : null)),
]);

function shortcut(days) {
  const command = el("code");
  const threshold = el("select", {}, [1, 2, 3, 5, 7, 14, 30].map(n =>
    el("option", { value: n, selected: String(n) === days }, `${n} days`)));
  const update = () => { command.textContent = `icestore refresh --if-under ${threshold.value}`; };
  threshold.addEventListener("change", update);
  update();
  showSheet("Set up a refresh shortcut",
    el("label", {}, "Refresh with less than", threshold),
    el("ol", {}, el("li", {}, "In Shortcuts, create a daily Time of Day automation."),
      el("li", {}, "Choose a-Shell’s Execute Long Command and enter:"), el("li", {}, command),
      el("li", {}, "Test it on Wi-Fi with the loopback VPN connected. Open Icestore if prompted.")),
    button("Close", closeSheet));
}

for (const [name, label] of Object.entries(TABS)) {
  tabs.append(el("button", { type: "button", "data-tab": name, click: () => select(name) }, icon(name), label));
}
addEventListener("tab", (e) => select(e.detail));
draw(null);
state.subscribe(draw);
state.refresh().then(openStore); // also for the updates in My Apps
