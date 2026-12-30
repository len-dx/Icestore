// The inputs of a question.

import { api } from "./state.js";
import { el, fileButton } from "./ui.js";

const INPUTS = {
  text: { type: "text", autocapitalize: "off", autocorrect: "off", autocomplete: "off" },
  email: { type: "email", autocomplete: "username", autocapitalize: "off" },
  password: { type: "password", autocomplete: "current-password" },
  code: { type: "text", inputmode: "numeric", autocomplete: "one-time-code" },
  check: { type: "checkbox" },
};
const ICON_SIZES = [120, 152, 167, 180];

const upload = async (name, data) => (await api("POST", "files?name=" + encodeURIComponent(name), data)).id;

// iOS wants square pictures without transparency.
async function iconFiles(file) {
  const address = URL.createObjectURL(file);
  try {
    const picture = new Image();
    picture.src = address;
    await picture.decode().catch(() => { throw new Error("This picture could not be read."); });
    const files = {};
    for (const size of ICON_SIZES) {
      const canvas = el("canvas", { width: size, height: size });
      const pen = canvas.getContext("2d", { alpha: false });
      pen.fillStyle = "#fff";
      pen.fillRect(0, 0, size, size);
      pen.imageSmoothingQuality = "high";
      const side = Math.min(picture.naturalWidth, picture.naturalHeight);
      pen.drawImage(picture, (picture.naturalWidth - side) / 2, (picture.naturalHeight - side) / 2, side, side, 0, 0, size, size);
      files[size] = await upload("icon.png", await new Promise((done) => canvas.toBlob(done, "image/png")));
    }
    return JSON.stringify(files);
  } finally {
    URL.revokeObjectURL(address);
  }
}

// `value` is hidden; the user sees names and buttons.
function chosen(f, draw) {
  const input = el("input", { type: "hidden", name: f.name });
  const shown = el("div", { class: "chosen" });
  const set = (value) => {
    input.value = value;
    shown.replaceChildren(...draw(value, set));
  };
  set(f.value);
  return el("div", { class: "field", role: "group", "aria-label": f.label }, el("div", {}, f.label), shown, input);
}

const remove = (label, work) => el("button", { type: "button", class: "plain", "aria-label": label, click: work }, "Remove");

const iconField = (f) => chosen(f, (value, set) => [
  value ? el("span", {}, "Another icon is chosen") : null,
  fileButton("Choose a picture", async (file) => set(await iconFiles(file))),
  value ? remove("Remove the icon", () => set("")) : null,
].filter(Boolean));

function filesField(f) {
  const names = Object.fromEntries(f.options);
  return chosen(f, (value, set) => {
    const ids = value ? value.split(",") : [];
    return [...ids.map((id) => el("div", { class: "file" }, el("span", {}, names[id] ?? "File"),
      remove("Remove " + (names[id] ?? "file"), () => set(ids.filter((i) => i !== id).join(","))))),
    fileButton("Add a file", async (file) => {
      const id = await upload(file.name, file);
      names[id] = file.name;
      if (!ids.includes(id)) set([...ids, id].join(","));
    })];
  });
}

function field(f) {
  if (f.kind === "credentials") {
    const multiple = f.name === "profiles";
    return el("label", {}, f.label, el("input", { type: "file", name: f.name, multiple }));
  }
  if (f.kind === "icon") return iconField(f);
  if (f.kind === "files") return filesField(f);
  if (f.kind === "choice") {
    return el("label", {}, f.label, el("select", { name: f.name }, f.options.map(([value, label]) =>
      el("option", { value, selected: value === f.value }, label))));
  }
  const input = el("input", { name: f.name, ...INPUTS[f.kind] });
  if (f.kind === "check") {
    input.checked = f.value === "1";
    return el("label", { class: "check" }, input, f.label);
  }
  input.value = f.value;
  return el("label", {}, f.label, input);
}

export function fields(all) {
  const more = all.filter((f) => f.more);
  return [...all.filter((f) => !f.more).map(field),
    more.length ? el("details", { open: more.some((f) => f.value) }, el("summary", {}, "More options"), more.map(field)) : null];
}
