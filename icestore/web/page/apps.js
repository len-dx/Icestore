// My Apps: what is installed, how long it works, and new installations.

import { setupRows } from "./setup.js";
import { api, state } from "./state.js";
import { closeSheet, showSheet, startTask } from "./tasks.js";
import { button, el, fileButton, notice, row, size } from "./ui.js";

const DAY = 86400;
const SOON = 2; // days
const path = (app) => "apps/" + encodeURIComponent(app.id);

export function timeLeft(expires, now = Date.now() / 1000) {
  const left = expires - now;
  if (left <= 0) return { text: "Expired. Refresh it to use it again.", bad: true };
  const count = left < DAY ? Math.max(1, Math.floor(left / 3600)) : Math.floor((left + 3600) / DAY); // a new one has 7 days, not 6
  const unit = left < DAY ? "hour" : "day";
  return { text: `${count} ${unit}${count === 1 ? "" : "s"} left`, bad: left < SOON * DAY };
}

export function appIcon(source, name) {
  const letter = el("span", { class: "app-icon", "aria-hidden": "true" }, [...name][0] ?? "?");
  if (!source) return letter;
  const picture = el("img", { class: "app-icon", src: source, alt: "", loading: "lazy" });
  picture.onerror = () => picture.replaceWith(letter);
  return picture;
}

function appSheet(app, update) {
  const act = (label, work, style) => button(label, async () => {
    closeSheet();
    await work();
  }, style);
  const until = new Date(app.expires * 1000).toLocaleString([], { dateStyle: "full", timeStyle: "short" });
  showSheet(app.name,
    el("p", { class: "text" }, [`Version ${app.version}`, app.id, `Works until ${until}`,
      update && `Version ${update.version} is in ${update.source}`,
      app.account && `Signed with ${app.account}`,
      app.manual && "Renew manually with your P12 and profiles.",
      app.file ? "" : "Icestore does not have its file any more. To change it, install it again.",
    ].filter(Boolean).join("\n")),
    el("div", { class: "buttons" },
      update ? act("Update", () => startTask("update", { ids: [app.id] })) : null,
      app.manual ? null : act("Refresh", () => startTask("refresh", { ids: [app.id] }), update ? "plain" : "main"),
      ...app.actions.filter((a) => (!state.now.native && !state.now.apps.export_certificate) || a.do !== "certificate")
        .map((a) => act(a.label, () => startTask(`${path(app)}/${a.do}`), "plain")),
      app.actions.some(a => a.do === "certificate") && (state.now.native || state.now.apps.export_certificate) ?
        act("Export certificate for manual import", () => startTask("certificates/export"), "plain") : null,
      app.file ? act("Change or install again", () => startTask(path(app) + "/change"), "plain") : null,
      app.file ? act("Inspect original IPA", () => startTask(path(app) + "/inspect"), "plain") : null,
      act("JIT settings", () => startTask(path(app) + "/jit-options"), "plain"),
      app.actions.some(a => a.do === "guests") ?
        fileButton("Copy local IPA to this instance", file => startTask(path(app) + "/guest-ipa", file)) : null,
      act("Back up documents", () => startTask(path(app) + "/backup"), "plain"),
      fileButton("Restore documents", (file) => startTask(path(app) + "/restore", file)),
      app.file ? act(app.retained ? "Check removal" : "Keep reinstall copy", () => startTask(path(app) + "/retain"), "plain") : null,
      app.retained ? act("Discard copy", () => startTask(`retained/${app.id}/forget`), "plain") : null,
      act("Delete", () => startTask(path(app) + "/remove"), "danger"),
      button("Close", closeSheet, "plain")));
}

function appRow(app, update) {
  const left = timeLeft(app.expires);
  return el("li", {}, appIcon(app.icon ? "api/" + path(app) + "/icon" : "", app.name),
    el("div", { class: "what" }, el("div", { class: "name" }, app.name),
      el("p", { class: left.bad ? "bad" : "soft" }, left.text),
      app.note ? el("p", { class: "bad" }, app.note) : null,
      update ? el("p", { class: "good" }, `Version ${update.version} is available`) : null,
      app.account ? el("p", { class: "soft" }, app.account) : null),
    button("Manage", async () => appSheet(app, update), "plain", "Manage " + app.name));
}

async function installFile(file) {
  notice("Copying the file to Icestore.", 0);
  try {
    await startTask("ipas?name=" + encodeURIComponent(file.name), file);
  } finally {
    notice("");
  }
}

function linkSheet() {
  const input = el("input", { type: "url", name: "url", inputmode: "url", autocapitalize: "off", autocorrect: "off",
    autocomplete: "off", placeholder: "https://" });
  const go = el("button", {}, "Download");
  showSheet("Install from a link", el("form", {
    novalidate: true,
    async submit(e) {
      e.preventDefault();
      go.disabled = true;
      try {
        await startTask("ipas/link", { url: input.value });
      } catch (problem) {
        notice(problem.message);
        go.disabled = false;
      }
    },
  }, el("label", {}, "Address of an IPA file", input),
  el("div", { class: "buttons" }, go, button("Cancel", closeSheet, "plain"))));
  input.focus();
}

const interruptedRow = (t) => row(
  t.kind === "install" ? "Installing " + (t.name || "an app") : t.kind === "update" ? "Updating apps" : "Refreshing apps", "iOS stopped Icestore before this was done.",
  button("Go on", () => startTask(`interrupted/${t.id}/resume`)),
  button("Dismiss", async () => {
    await api("POST", `interrupted/${t.id}/forget`, {});
    await state.refresh();
  }, "plain"));

export function appsView(now) {
  const { list, damaged } = now.apps;
  const updates = new Map(now.store.updates.map((u) => [u.id, u]));
  const ready = now.setup.every((s) => s.done);
  return [
    now.interrupted.length ? el("ul", { class: "rows" }, now.interrupted.map(interruptedRow)) : null,
    now.jit.length ? el("p", { role: "status" }, `Leave Icestore open while you use ${now.jit.join(" and ")}: it keeps JIT going.`) : null,
    damaged ? el("p", { class: "bad" }, "The list of installed apps was damaged. Apps that are missing here still work; " +
      "install them again to refresh them.") : null,
    ready ? null : el("p", {}, "Set up Icestore first. You do this once."),
    ready ? null : setupRows(now),
    now.apps.panels?.length ? el("ul", { class: "rows" }, now.apps.panels.map(({ name, values }) =>
      row(name, Object.entries(values).map(([k, v]) => k === "expiry" ?
        (v ? "Next expiry: " + new Date(v * 1000).toLocaleString() : "No apps") :
        k === "space" ? `${size(v)} free` : `Updates: ${v}`).join(" · ")))) : null,
    list.length ? el("ul", { class: "rows apps" }, list.map((a) => appRow(a, updates.get(a.id)))) : null,
    now.apps.inactive?.length ? el("section", {}, el("h2", {}, "Inactive"),
      el("ul", { class: "rows" }, now.apps.inactive.map(a => row(a.name, `Version ${a.version} · IPA and install settings only`,
        button("Reactivate", () => startTask(`retained/${a.id}/activate`)),
        button("Discard", () => startTask(`retained/${a.id}/forget`), "danger"))))) : null,
    ready && !list.length ? el("p", {}, "No apps yet. Choose an IPA file, or enter the address of one.") : null,
    el("div", { class: "actions" },
      updates.size ? button("Update all", () => startTask("update")) : null,
      list.length ? button("Refresh all", () => startTask("refresh"), updates.size ? "plain" : "main") : null,
      list.length ? button("Refresh expiring", () => startTask("refresh/due"), "plain") : null,
      now.apps.retry ? button(`Retry skipped (${now.apps.retry})`, () => startTask("refresh/retry"), "plain") : null,
      fileButton(ready ? "Install from a file" : "Sign an IPA with P12", installFile, list.length || !ready ? "plain" : "main"),
      ready ? button("From a link", async () => linkSheet(), "plain") : null),
  ];
}
