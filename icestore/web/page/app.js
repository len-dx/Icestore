// The three tabs.

import { api, state } from "./state.js";
import { showLog, startTask } from "./tasks.js";
import { button, el, fileButton, icon, row } from "./ui.js";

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
}

function draw(now) {
  for (const b of tabs.children) {
    if (b.dataset.tab === tab) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  if (!now) return;
  // A running task changes the state several times a second; the tab is drawn again only for its own part.
  const { tasks, ...rest } = now;
  const key = tab + JSON.stringify(rest);
  if (key === drawn) return;
  drawn = key;
  view.replaceChildren(el("h1", {}, TABS[tab]), ...views[tab](now).filter(Boolean));
}

registerView("store", () => [
  el("p", {}, "The store is not part of this version yet."),
  el("p", { class: "soft" }, "Later you will add sources here and get apps and updates from them."),
]);

registerView("apps", (now) => {
  const left = now.interrupted.map((t) => row("Interrupted: " + t.kind, "iOS stopped Icestore before this was done.",
    button("Dismiss", async () => {
      await api("POST", `interrupted/${t.id}/forget`, {});
      await state.refresh();
    }, "plain")));
  const steps = now.setup.map((s) => row(s.name, s.text,
    s.done ? el("span", { class: "good" }, "Done") : button(s.button, () => startTask(s.start))));
  return [
    left.length ? el("ul", { class: "rows" }, left) : null,
    now.setup.every((s) => s.done)
      ? el("p", {}, "Setup is done. Signing and installing apps are not part of this version yet.")
      : el("p", {}, "Set up Icestore first. You do this once."),
    el("ul", { class: "rows" }, steps),
  ];
});

const accountRow = (a) => row(a.shown, a.current ? "New apps are signed with this one." : null,
  a.current ? null : button("Use", async () => {
    await api("POST", `accounts/${a.id}/select`, {});
    await state.refresh();
  }, "plain"),
  button("Sign out", () => startTask(`accounts/${a.id}/remove`), "plain"));

registerView("settings", (now) => [
  el("h2", {}, "Apple ID"),
  el("ul", { class: "rows" }, now.accounts.map(accountRow),
    row(now.accounts.length ? "Another Apple ID" : "Not signed in", now.accounts.length ? null :
      "Apple needs an Apple ID to sign apps. A free one is enough.", button("Sign in", () => startTask("signin"))),
    now.accounts.length ? row("Certificate", "Share it with another sideloading tool, so that neither replaces the other's.",
      button("Export", () => startTask("certificates/export"), "plain"),
      fileButton("Import", (file) => startTask("certificates/import", file))) : null),
  el("h2", {}, "Anisette"),
  el("p", { class: "soft" }, "Apple wants proof that a sign-in comes from a real machine."),
  el("ul", { class: "rows" },
    row("Source", now.anisette.server || "This device", button("Change", () => startTask("anisette/source"), "plain")),
    row("Test Anisette", now.anisette.registered ? "This device is registered with Apple." :
      "Registers this device with Apple. No Apple ID is used.",
    button("Test", () => startTask("anisette/test")))),
  el("h2", {}, "Help"),
  el("ul", { class: "rows" },
    row("Log", "Passwords, codes and addresses are left out.", button("Show", showLog, "plain")),
    row("Version", null, el("span", { class: "soft numbers" }, now.version))),
]);

for (const [name, label] of Object.entries(TABS)) {
  tabs.append(el("button", { type: "button", "data-tab": name, click: () => select(name) }, icon(name), label));
}
draw(null);
state.subscribe(draw);
state.refresh();
