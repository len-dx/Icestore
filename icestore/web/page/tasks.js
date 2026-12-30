// The sheet that shows a task: its progress, its questions and how it ended.

import { fields } from "./fields.js";
import { api, running, state } from "./state.js";
import { button, el, notice, row } from "./ui.js";

const sheet = document.getElementById("sheet");
const bar = document.getElementById("task-bar");
let open = null; // the task shown in the sheet
let hidden = null; // a running task the user put away
let shown = ""; // what the sheet was drawn from

// What an error suggests to do.
const ACTIONS = {
  log: () => button("Show log", showLog, "plain"),
  signin: () => button("Sign in", () => startTask("signin")),
  setup: () => button("Open Settings", async () => {
    close();
    dispatchEvent(new CustomEvent("tab", { detail: "settings" }));
  }, "plain"),
};

const title = (text) => el("h2", { id: "sheet-title" }, text);

function show(...content) {
  sheet.replaceChildren(...content.filter(Boolean));
  if (!sheet.open) sheet.showModal();
}

export function openTask(id) {
  open = id;
  hidden = null;
  shown = "";
  if (state.now) update(state.now);
}

// Starts work on the server and shows it.
export async function startTask(path, body = {}) {
  const task = await api("POST", path, body);
  await state.refresh();
  openTask(task.id);
}

export async function showLog() {
  const lines = (await api("GET", "log")).join("\n") || "The log is empty.";
  open = null;
  show(title("Log"), el("pre", { class: "log", tabindex: "0", "aria-label": "Log" }, lines),
    el("div", { class: "buttons" }, button("Copy", async () => {
      // a-Shell's web view has no clipboard for pages, so Icestore copies there.
      if (!(await api("POST", "log/copy", {})).copied) await navigator.clipboard.writeText(lines);
      notice("Copied");
    }, "plain"), button("Close", close)));
}

export function showSheet(name, ...content) {
  open = null;
  shown = "";
  show(title(name), ...content);
}

function close() {
  open = null;
  shown = "";
  if (sheet.open) sheet.close();
}

export const closeSheet = close;

function putAway() {
  hidden = open;
  close();
  if (state.now) update(state.now);
}

sheet.addEventListener("cancel", (e) => {
  e.preventDefault();
  const task = state.now?.tasks.find((t) => t.id === open);
  if (task && running(task)) putAway();
  else close();
});

export function renderQuestion(q, send) {
  let pressed = q.buttons[0].id;
  const form = el("form", {
    novalidate: true, // the server says what is wrong, in plain words
    async submit(e) {
      e.preventDefault();
      const values = { button: pressed };
      for (const input of form.querySelectorAll("[name]")) {
        if (input.type !== "file") values[input.name] = input.type === "checkbox" ? (input.checked ? "1" : "") : input.value;
      }
      const buttons = form.querySelectorAll("button");
      for (const b of buttons) b.disabled = true;
      try {
        if (pressed !== "cancel") {
          for (const input of form.querySelectorAll('input[type="file"][name]')) {
            const ids = [];
            for (const file of input.files) ids.push((await api("POST", `credentials/${q.id}`, file)).id);
            values[input.name] = ids.join(",");
          }
        }
        await send(values);
      } catch (problem) {
        notice(problem.message);
        for (const b of buttons) b.disabled = false;
      }
    },
  }, title(q.title), q.text ? el("p", { class: "text" }, q.text) : null, fields(q.fields),
  el("div", { class: "buttons" }, q.buttons.map((b) =>
    el("button", { class: b.style, click() { pressed = b.id; } }, b.label))));
  return form;
}

function dashboard(data) {
  const { team, limit, ids, apps, devices, registered, certificates, groups } = data;
  const expiry = (seconds) => {
    if (!seconds) return null;
    const expired = seconds * 1000 <= Date.now();
    return el("span", { class: expired ? "bad" : "soft" },
      `${expired ? "Expired" : "Expires"} ${new Date(seconds * 1000).toLocaleDateString()}`);
  };
  const metric = (label, value) => el("div", {}, el("strong", {}, value), el("span", {}, label));
  const section = (label, items, hint, open = false) => el("details", { open },
    el("summary", {}, el("span", {}, label), el("span", { class: "soft" }, items.length)),
    hint ? el("p", { class: "soft" }, hint) : null,
    items.length ? el("ul", { class: "rows" }, items) : el("p", { class: "soft" }, "None listed."));
  return el("div", { class: "dashboard" },
    el("div", { class: "team" }, el("strong", {}, team), limit ? el("span", {}, "Free team") : null),
    el("div", { class: "metrics" },
      metric("Managed apps", apps.length), metric("Devices", devices), metric("IDs used", limit ? `${ids.length}/${limit}` : ids.length)),
    el("p", { class: registered ? "good" : "soft" },
      registered ? "This device is registered." : "Registration for this device is unconfirmed."),
    limit ? el("div", {}, el("progress", { value: ids.length, max: limit, "aria-label": "App IDs used" }),
      el("p", { class: "soft" }, `${Math.max(0, limit - ids.length)} App IDs remaining. Free teams normally allow 3 active apps across installers.`)) : null,
    section("Managed profiles", apps.map(a => row(a.name,
      `${a.profiles} profile${a.profiles === 1 ? "" : "s"} · ${a.renewal}`, expiry(a.expires))), null, !!apps.length),
    section("App IDs", ids.map(a => row(a.id, null, expiry(a.expires))),
      "To reuse an ID, select it under More options when installing with this team."),
    section("Certificates", certificates.map(c => row(c.name, `Serial ending in ${c.suffix}`, expiry(c.expires)))),
    section("App groups", groups.map(group => row(group))));
}

function draw(task) {
  if (task.state === "asking") {
    const q = task.question;
    show(renderQuestion(q, async (values) => {
      await api("POST", `tasks/${task.id}/answer`, { question: q.id, values });
      await state.refresh();
    }));
    sheet.querySelector("form > label > input, form > label > select, .buttons button")?.focus();
    return;
  }
  if (task.state === "running") {
    show(title(task.text), el("progress", { max: 100, "aria-label": task.text }),
      el("div", { class: "buttons" }, button("Hide", putAway, "plain"),
        button("Stop", () => api("POST", `tasks/${task.id}/cancel`, {}), "danger")));
    return;
  }
  if (task.state === "cancelled") {
    close();
    return;
  }
  const failed = task.state === "failed";
  if (!failed && task.kind === "dashboard") {
    show(title("Developer account"), dashboard(task.result),
      el("div", { class: "buttons" }, button("Close", close)));
    sheet.scrollTop = 0;
    return;
  }
  show(title(failed ? "That did not work" : "Done"),
    el("p", { class: failed ? "text failed" : "text" }, failed ? task.error.text : task.result?.text ?? ""),
    el("div", { class: "buttons" }, failed ? ACTIONS[task.error.action]?.() : null,
      button("Close", close)));
}

function update(now) {
  const active = now.tasks.filter(running);
  const asking = active.find((t) => t.state === "asking");
  // A question is always shown, also after the page was loaded again.
  if (asking && open !== asking.id && (!hidden || hidden !== asking.id)) openInstead(asking.id);
  else if (!open && !sheet.open && active.length && !hidden) open = active[0].id;

  const task = now.tasks.find((t) => t.id === open);
  if (task) {
    const key = [task.id, task.state, task.text, task.question?.id].join("|");
    if (key !== shown) {
      shown = key;
      draw(task);
    }
    const progress = task.state === "running" && sheet.querySelector("progress");
    if (progress && task.percent === null) progress.removeAttribute("value");
    else if (progress) progress.value = task.percent;
  }

  const away = now.tasks.find((t) => t.id === hidden);
  if (away && !running(away)) {
    hidden = null;
    if (away.state !== "cancelled" && !open) openTask(away.id);
  }
  bar.hidden = !hidden;
  if (hidden && away) {
    const label = away.state === "asking" ? "Icestore has a question" : away.text;
    bar.textContent = away.percent === null ? label : `${label}, ${away.percent}%`;
  }
}

function openInstead(id) {
  open = id;
  hidden = null;
  shown = "";
}

bar.addEventListener("click", () => openTask(hidden));
state.subscribe(update);
