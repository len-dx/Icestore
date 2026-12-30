// Building blocks. Text from outside is only ever set as text, never as HTML.

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (typeof value === "function") node.addEventListener(name, value);
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

const SVG = "http://www.w3.org/2000/svg";
const ICONS = {
  store: ["M4 9.5 5.5 4h13L20 9.5", "M4 9.5a2.7 2.7 0 0 0 5.3 0 2.7 2.7 0 0 0 5.4 0 2.7 2.7 0 0 0 5.3 0", "M5.5 13v7h13v-7"],
  apps: ["M4 4h6.5v6.5H4z", "M13.5 4H20v6.5h-6.5z", "M4 13.5h6.5V20H4z", "M13.5 13.5H20V20h-6.5z"],
  settings: ["M4 7h9", "M17 7h3", "M4 17h3", "M11 17h9", "M15 5v4", "M9 15v4"],
};

export function icon(name) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) {
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

let hide;

export function notice(text, seconds = 6) {
  clearTimeout(hide);
  const node = document.getElementById("notice");
  node.textContent = text;
  if (node.matches(":popover-open")) node.hidePopover();
  if (text) node.showPopover(); // again, so that it is above an open sheet
  if (text && seconds) hide = setTimeout(() => notice(""), seconds * 1000);
}

// A button that cannot be pressed twice and says why its work failed.
export function button(label, work, style = "main", name = null) {
  const node = el("button", {
    type: "button", class: style, "aria-label": name, async click() {
      node.disabled = true;
      try {
        await work();
      } catch (e) {
        notice(e.message);
      } finally {
        node.disabled = false;
      }
    },
  }, label);
  return node;
}

// A button that lets the user choose a file and hands it to `work`.
export function fileButton(label, work, style = "plain") {
  const input = el("input", { type: "file", hidden: true, "aria-label": label });
  const node = button(label, () => new Promise((done, failed) => {
    input.value = "";
    input.onchange = () => input.files.length ? work(input.files[0]).then(done, failed) : done();
    input.oncancel = () => done();
    input.click();
  }), style);
  return el("span", {}, node, input);
}

export function stack(...actions) {
  return el("div", { class: "action-stack" }, ...actions);
}

// One line of a list: a name, an explanation, and what can be done.
export function row(name, text, ...actions) {
  return el("li", {}, el("div", { class: "what" }, el("div", { class: "name" }, name),
    text ? el("p", { class: "soft" }, text) : null), actions.filter(Boolean));
}

export function size(bytes) {
  if (bytes >= 1e9) return (bytes / 1e9).toFixed(1) + " GB";
  return (bytes ? Math.max(1, Math.round(bytes / 1e6)) : 0) + " MB";
}
