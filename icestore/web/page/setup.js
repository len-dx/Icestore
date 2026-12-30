// The steps before the first app, and the same things again under Settings.

import { closePicture, openPicture, pictureIsOpen } from "./pip.js";
import { startTask } from "./tasks.js";
import { button, el, fileButton, row, stack } from "./ui.js";

export function pairButton(label, style) {
  return button(label, async () => {
    openPicture(); // has to come first, see pip.js
    try {
      await startTask("pair");
    } catch (e) {
      closePicture();
      throw e;
    }
  }, style);
}

const pairFile = (label) => fileButton(label, (file) => startTask("pairing/import", file));

function pairActions(device, label, style, fileLabel) {
  if (device.pairing) return [
    device.pairing.state === "code" ? el("strong", {}, "Pairing code: " + device.pairing.code) : null,
    pictureIsOpen() ? null : button("Show the code over Settings", async () => openPicture(), "plain"),
  ];
  return [device.can_pair ? pairButton(label, style) : null,
    pairFile(fileLabel || (device.can_pair ? "Use a file" : "Choose the file"))];
}

export function setupRows(now) {
  return el("ul", { class: "rows" }, now.setup.map((s) => row(s.name, s.text, ...(
    s.done ? [el("span", { class: "good" }, "Done")]
      : s.id === "pairing" ? pairActions(now.device, s.button)
        : [button(s.button, () => startTask(s.start))]))));
}

export function deviceRows(now) {
  const d = now.device;
  const known = [d.name, d.ios && "iOS " + d.ios].filter(Boolean).join(", ");
  const actions = stack(...pairActions(d, d.paired ? "Pair again" : "Pair", "plain", "Import pairing file"),
    d.paired ? button("Export pairing file", () => startTask("pairing/export"), "plain") : null);
  // WebKit can omit rendered button text while the disclosure is collapsed.
  for (const action of actions.querySelectorAll("button")) action.setAttribute("aria-label", action.textContent);
  return el("ul", { class: "rows" },
    row("Loopback VPN", d.vpn ? "It worked the last time." : "Not set up yet.", button("Set up", () => startTask("vpn"), "plain")),
    el("li", {}, el("details", { class: "pair-panel", open: !!d.pairing },
      el("summary", {}, el("span", { class: "name" }, "Pairing"),
        el("span", { class: d.paired ? "good" : "soft" }, d.paired ? "Paired" : "Not paired")),
      d.paired && known ? el("p", { class: "soft" }, known) : null,
      actions)),
    d.paired ? row("Connection", "Asks the device for its services.", button("Check", () => startTask("device/check"), "plain")) : null);
}
