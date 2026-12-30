// The store: a list with a search, the page of an app, and the sources.
// It keeps its own nodes, so that a change of the state does not disturb typing or scrolling.

import { api, state } from "./state.js";
import { closeSheet, showSheet, startTask } from "./tasks.js";
import { button, el, fileButton, notice, size } from "./ui.js";

const LOADING_AT_ONCE = 3; // pictures; WebKit has six connections, and the rest of the page needs some
export const storeRoot = el("div", {});
let place = null; // what is shown: { name, update(now) }

const date = (seconds) => new Date(seconds * 1000).toLocaleDateString([], { dateStyle: "medium" });
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const query = (values) => new URLSearchParams(Object.entries(values).filter(([, v]) => v));

// Pictures come through Icestore, a few at a time and only when they can be seen.
const waiting = [];
const failed = new Set();
let loading = 0;

function loadNext() {
  while (loading < LOADING_AT_ONCE && waiting.length) {
    const { node, url } = waiting.pop(); // the newest: that is where the user is
    if (!node.isConnected || failed.has(url)) continue;
    loading += 1;
    const image = el("img", { class: node.className, alt: "" });
    const done = (good) => () => {
      loading -= 1;
      if (good) node.replaceWith(image);
      else failed.add(url);
      loadNext();
    };
    image.onload = done(true);
    image.onerror = done(false);
    image.src = "api/store/picture?" + query({ url });
  }
}

const seen = new IntersectionObserver((entries) => {
  for (const e of entries.filter((x) => x.isIntersecting)) {
    seen.unobserve(e.target);
    waiting.push({ node: e.target, url: e.target.dataset.url });
  }
  loadNext();
}, { rootMargin: "200px" });

function picture(url, style, text = "") {
  const node = el("span", { class: style, "aria-hidden": "true", "data-url": url || null }, text);
  if (url && !failed.has(url)) seen.observe(node);
  return node;
}

const appPicture = (a) => picture(a.icon, "app-icon", [...a.name][0]);

function show(next, ...nodes) {
  const first = !place;
  place = next;
  storeRoot.replaceChildren(...nodes.flat().filter(Boolean));
  if (state.now) next.update?.(state.now);
  if (!first) storeRoot.querySelector("h1").focus({ preventScroll: true }); // tells a screen reader where it is
  scrollTo(0, 0);
}

const back = (label = "Store") => button("Back to " + label, async () => showList(), "plain back");

const heading = (text) => el("h1", { tabindex: "-1" }, text);

// the list

let wanted = { q: "", category: "", source: "", view: "" };

function showList() {
  let last = 0; // the newest question; older answers are dropped
  let from = 0;
  let total = 0;
  let version = null;
  let typing;
  const hint = el("div", {});
  const news = el("div", {});
  const list = el("ul", { class: "rows apps", hidden: true });
  const count = el("p", { class: "soft", role: "status" });
  const end = el("div", { class: "end" });
  const search = el("input", { type: "search", class: "search", "aria-label": "Search apps", placeholder: "Search",
    autocapitalize: "off", autocorrect: "off", autocomplete: "off", enterkeyhint: "search" });
  search.value = wanted.q;
  const category = el("select", { "aria-label": "Category" });
  const source = el("select", { "aria-label": "Source" });
  const view = el("select", { "aria-label": "Collection" });
  options(view, "All apps", [["featured", "Featured in source news"], ["active", "Most releases in 30 days"],
    ["recent", "Recently updated"], ["favorite", "Favorites"], ["wishlist", "Wishlist"]], wanted.view);
  view.className = "search";
  const filters = el("div", { class: "filters", hidden: true }, category, source);

  async function load(start) {
    const mine = ++last;
    let answer;
    try {
      answer = await api("GET", "store?" + query({ ...wanted, from: start }));
    } catch (e) {
      if (mine === last) notice(e.message);
      return;
    }
    if (mine !== last || here !== place) return;
    if (!start) list.replaceChildren();
    list.append(...answer.list.map(listRow));
    from = start + answer.list.length;
    total = answer.total;
    list.hidden = !total;
    count.textContent = total ? plural(total, "app") : state.now?.store.sources.length ? "No app found." : "";
    options(category, "All categories", answer.categories.map((c) => [c, c[0].toUpperCase() + c.slice(1)]), wanted.category);
    category.hidden = answer.categories.length < 2;
    filters.hidden = category.hidden && source.hidden;
    if (from < total && answer.list.length) more.observe(end); // tells at once if the end can still be seen
  }

  const more = new IntersectionObserver((entries) => {
    if (!entries.some((e) => e.isIntersecting)) return;
    more.unobserve(end);
    load(from);
  }, { rootMargin: "600px" });

  search.addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(() => {
      wanted.q = search.value;
      load(0);
    }, 200);
  });
  for (const [name, node] of [["category", category], ["source", source], ["view", view]]) {
    node.addEventListener("change", () => {
      wanted[name] = node.value;
      load(0);
    });
  }

  const here = {
    name: "list",
    update(now) {
      const { sources, revision, busy } = now.store;
      const on = sources.filter((s) => s.enabled);
      if (!on.some((s) => s.id === wanted.source)) wanted.source = "";
      options(source, "All sources", on.map((s) => [s.id, s.name]), wanted.source);
      source.hidden = on.length < 2;
      filters.hidden = category.hidden && source.hidden;
      view.hidden = search.hidden = !sources.length;
      const old = on.filter((s) => s.error);
      hint.replaceChildren(...[
        sources.length ? null : el("p", {}, "The store shows the apps of sources you add. Get the address of a source from " +
          "someone you trust."),
        busy ? el("p", { class: "soft" }, "Asking the sources for news.") : null,
        old.length && !busy ? el("p", { class: "bad" }, old.length === 1 ? `${old[0].name} could not be asked. You see what ` +
          `it had on ${date(old[0].checked)}.` : `${old.length} sources could not be asked. You see older copies.`) : null,
      ].filter(Boolean));
      // Somebody reading further down keeps the list as it is.
      if (version === null || (revision !== version && !busy && from <= 40)) {
        version = revision;
        load(0);
        loadNews(news, () => here === place);
      }
    },
  };
  show(here, heading("Store"), el("div", { class: "actions top" },
    button("Sources", async () => showSources(), "plain")), hint, search, view, filters, news, count, list, end);
}

function options(select, all, values, chosen) {
  const text = JSON.stringify(values);
  if (select.dataset.values !== text) {
    select.dataset.values = text;
    select.replaceChildren(...[["", all], ...values].map(([value, label]) => el("option", { value }, label)));
  }
  select.value = chosen;
}

const listRow = (a) => el("li", {}, appPicture(a),
  el("div", { class: "what" }, el("div", { class: "name" }, a.name), a.subtitle ? el("p", { class: "soft" }, a.subtitle) : null,
    a.version ? null : el("p", { class: "soft" }, "Not for this iOS version")),
  button("View", () => showApp(a.source, a.id), "plain", "View " + a.name));

async function loadNews(node, wantedStill) {
  const all = await api("GET", "store/news").catch(() => []);
  if (!wantedStill()) return;
  node.replaceChildren(...(all.length ? [el("details", {}, el("summary", {}, `News (${all.length})`),
    el("ul", { class: "news" }, all.slice(0, 30).map((n) => el("li", {},
      el("div", { class: "name" }, n.title),
      el("p", { class: "soft" }, [n.source_name, n.date && date(n.date)].filter(Boolean).join(", ")),
      n.caption ? el("p", { class: "text" }, n.caption) : null,
      n.known ? button("View app", () => showApp(n.source, n.app), "plain") : null,
      n.url ? el("a", { href: n.url, target: "_blank", rel: "noopener noreferrer" }, "Read more") : null))))] : []));
}

// an app

const about = (v) => [v.date && date(v.date), v.size && size(v.size)].filter(Boolean).join(", ");

async function showApp(source, id) {
  const a = await api("GET", "store/app?" + query({ source, id }));
  const install = (index) => () => startTask("store/install", { source, id, version: index });
  const best = a.best === null ? null : a.versions[a.best];
  const newer = state.now.store.updates.find((u) => u.version === a.version &&
    state.now.apps.list.some((x) => x.id === u.id && x.original === a.id));
  const label = newer ? "Update" : a.installed ? "Install again" : "Install";
  const pref = a.preferences || {};
  const set = async (key, value) => {
    await api("POST", "store/preferences", { source, id, key, value });
    await state.refresh();
    await showApp(source, id);
  };
  const toggle = (key, off, on) => {
    const active = !!pref[key];
    const node = button(active ? on : off, () => set(key, !active), "plain");
    node.setAttribute("aria-pressed", String(active));
    return node;
  };
  const channel = el("select", { "aria-label": "Update channel" });
  options(channel, "Automatic", [["stable", "Stable only"], ["beta", "Include betas"], ["nightly", "Include nightlies"]],
    pref.channel === "auto" ? "" : pref.channel || "");
  channel.addEventListener("change", () => set("channel", channel.value || "auto").catch(e => notice(e.message)));
  show({ name: "app" }, back(),
    el("div", { class: "app-head" }, appPicture(a), el("div", {}, heading(a.name),
      el("p", { class: "soft" }, a.developer || a.subtitle))),
    a.installed ? el("p", {}, `Version ${a.installed} is installed.`) : null,
    best ? el("p", {}, [`Version ${best.version}`, about(best)].filter(Boolean).join(", ")) :
      el("p", { class: "bad" }, "No version of this app works with this device's iOS."),
    el("div", { class: "store-actions" },
      best ? button(label, newer ? () => startTask("update", { ids: [newer.id] }) : install(a.best)) : null,
      best && a.livecontainer ? button("Open in LiveContainer", () =>
        api("POST", "store/livecontainer", { source, id, version: a.best }), "plain") : null,
      toggle("favorite", "Favorite", "Favorited"),
      toggle("wishlist", "Add to wishlist", "On wishlist")),
    el("label", {}, "Update channel", channel),
    pref.ignore ? button(`Stop ignoring ${pref.ignore}`, () => set("ignore", ""), "plain") :
      newer ? button(`Ignore ${newer.version}`, () => set("ignore", newer.version), "plain") : null,
    a.screenshots.length ? el("div", { class: "shots", tabindex: "0", role: "group", "aria-label": "Screenshots" },
      a.screenshots.map((s) => picture(s, "shot"))) : null,
    a.description ? el("p", { class: "text" }, a.description) : null,
    best?.notes ? [el("h2", {}, "What is new"), el("p", { class: "text" }, best.notes)] : null,
    a.permissions.length ? [el("h2", {}, "It may ask for"), el("ul", { class: "rows" }, a.permissions.map(([name, why]) =>
      el("li", {}, el("div", { class: "what" }, el("div", { class: "name" }, name[0].toUpperCase() + name.slice(1)),
        why ? el("p", { class: "soft" }, why) : null))))] : null,
    el("h2", {}, "Source"),
    el("p", {}, a.source_name),
    a.others.length ? el("div", { class: "actions" }, a.others.map((o) =>
      button("See it in " + o.name, () => showApp(o.source, id), "plain"))) : null,
    el("details", {}, el("summary", {}, `All versions (${a.versions.length})`),
      el("ul", { class: "rows" }, a.versions.map((v, i) => el("li", {},
        el("div", { class: "what" }, el("div", { class: "name" }, v.version + (v.build ? ` (${v.build})` : "")),
          el("p", { class: "soft" }, about(v)),
          v.fits ? null : el("p", { class: "soft" }, v.min_os ? `Needs iOS ${v.min_os}` : "Not for this iOS version"),
          v.notes ? el("details", {}, el("summary", {}, "Release notes"), el("p", { class: "text" }, v.notes)) : null),
        v.fits ? button("Install", install(i), "plain", "Install version " + v.version) : null)))));
}

// the sources

function showSources() {
  const text = el("textarea", { rows: 2, placeholder: "https://", autocapitalize: "off",
    autocorrect: "off", spellcheck: "false" });
  const list = el("div", {});
  let drawn = "";
  const post = async (path, body = {}) => {
    await api("POST", path, body);
    await state.refresh();
  };
  const line = (s, index) => el("li", { draggable: "true",
    dragstart(e) { e.dataTransfer.setData("text/plain", s.id); },
    dragover(e) { e.preventDefault(); },
    drop(e) {
      e.preventDefault();
      const id = e.dataTransfer.getData("text/plain");
      const from = state.now.store.sources.findIndex(x => x.id === id);
      if (from >= 0) post(`sources/${id}/move`, { by: index - from }).catch(error => notice(error.message));
    } },
    s.icon ? picture(s.icon, "app-icon") : null,
    el("div", { class: "what" }, el("div", { class: "name" }, s.name), el("p", { class: "soft" }, s.url),
      s.error ? el("p", { class: "bad" }, s.error) : null,
      el("p", { class: "soft" }, s.enabled ? "Copy from " + date(s.checked) : "Switched off")),
    button(s.enabled ? "Switch off" : "Switch on", () => post(`sources/${s.id}/enable`, { on: !s.enabled }), "plain",
      `${s.enabled ? "Switch off" : "Switch on"} ${s.name}`),
    index ? button("Move to the top", () => post(`sources/${s.id}/first`), "plain", `Move ${s.name} to the top`) : null,
    index ? button("Up", () => post(`sources/${s.id}/move`, { by: -1 }), "plain", `Move ${s.name} up`) : null,
    index < state.now.store.sources.length - 1 ? button("Down", () => post(`sources/${s.id}/move`, { by: 1 }), "plain", `Move ${s.name} down`) : null,
    button("Remove", async () => askRemove(s), "danger", "Remove " + s.name));
  const askRemove = (s) => showSheet(`Remove ${s.name}?`,
    el("p", {}, "Apps you installed from it stay, but it gives them no more updates."),
    el("div", { class: "buttons" }, button("Remove", async () => {
      await post(`sources/${s.id}/remove`);
      closeSheet();
    }, "danger"), button("Cancel", closeSheet, "plain")));
  show({
    name: "sources",
    update(now) {
      const { sources, busy } = now.store;
      const key = JSON.stringify([sources, busy]);
      if (key === drawn) return;
      drawn = key;
      list.replaceChildren(...(sources.length ? [
        el("ul", { class: "rows wide" }, sources.map(line)),
        el("div", { class: "actions" }, ...["txt", "json"].map(format =>
          button("Export " + format.toUpperCase(), () => startTask("sources/export", { format }), "plain"))),
        sources.length > 1 ? el("p", { class: "soft" }, "If several sources have the same app, the upper one comes first.") : null,
        el("div", { class: "actions" }, busy ? el("p", { class: "soft" }, "Asking the sources for news.") :
          button("Ask for news now", () => post("sources/refresh", { now: true }), "plain")),
      ].filter(Boolean) : []));
    },
  }, back(), heading("Sources"),
  el("label", {}, "Add a source", text),
  el("p", { class: "soft" }, "You can paste several addresses at once."),
  el("div", { class: "actions top" }, button("Add", async () => {
    await startTask("sources", { text: text.value });
    text.value = "";
  }), fileButton("Import TXT or JSON", async (file) => {
    if (file.size > 1 << 20) throw new Error("Choose a list smaller than 1 MB.");
    text.value = await file.text();
    text.focus();
    notice("Review the addresses, then tap Add.");
  })), list);
}

export function updateStore(now) {
  if (!place) showList();
  else place.update?.(now);
}

// Looks for news if the last look was a while ago.
export function openStore() {
  if (state.now?.apps.preferences?.safe === "1") return;
  if (state.now?.store.sources.length) api("POST", "sources/refresh", {}).catch(() => {});
}
