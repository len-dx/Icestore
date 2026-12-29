// Shows the pairing code over Settings, in Picture in Picture. That also keeps a-Shell running there.
//
// What iOS needs: Picture in Picture is asked for before play(), both directly in the tap (otherwise the
// video opens full screen); the video element stays rendered; the picture changes all the time.

import { state } from "./state.js";

const MODE = "picture-in-picture";
const canvas = document.createElement("canvas");
canvas.width = 640;
canvas.height = 360;
const pen = canvas.getContext("2d");
const video = document.createElement("video");
video.className = "pip";
video.muted = true;
video.setAttribute("aria-hidden", "true");
video.tabIndex = -1;
document.body.append(video);

let shown = { state: "announcing", code: "" };
let timer;
let ending;
let blink = false;

const LINES = {
  announcing: ["Open Settings, Privacy & Security,", "Developer Mode, then tap Pair"],
  connected: ["Starting pairing…", "Keep Icestore open"],
  wrong_code: ["That was not the code", "Tap Pair with Icestore again"],
  paired: ["Paired", "Go back to Icestore"],
  failed: ["That did not work", "Go back to Icestore"],
};

function draw() {
  pen.fillStyle = "#0d1a22";
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.textAlign = "center";
  pen.fillStyle = "#8fcbe6";
  pen.font = "600 30px -apple-system, system-ui, sans-serif";
  pen.fillText("Icestore", 320, 62);
  pen.fillStyle = "#f2f7fa";
  if (shown.state === "code") {
    pen.font = "36px -apple-system, system-ui, sans-serif";
    pen.fillText("Type this code", 320, 140);
    pen.font = "700 130px -apple-system, system-ui, sans-serif";
    pen.fillText(shown.code.slice(0, 3) + " " + shown.code.slice(3), 320, 275);
  } else {
    pen.font = "600 36px -apple-system, system-ui, sans-serif";
    (LINES[shown.state] ?? LINES.announcing).forEach((line, i) => pen.fillText(line, 320, 160 + i * 58));
  }
  blink = !blink; // without a change no new frame is sent
  pen.fillStyle = blink ? "#0d1a22" : "#0d1a23";
  pen.fillRect(0, 0, 1, 1);
}

draw();
if (canvas.captureStream) video.srcObject = canvas.captureStream(8);

const inPicture = () => video.webkitPresentationMode === MODE || document.pictureInPictureElement === video;

function tick() {
  draw();
  if (video.paused && inPicture()) video.play().catch(() => {}); // iOS pauses it when a-Shell leaves the front
}

// Call directly in a tap, before anything is awaited.
export function openPicture() {
  clearTimeout(ending);
  clearInterval(timer);
  shown = state.now?.device?.pairing ?? { state: "announcing", code: "" };
  timer = setInterval(tick, 250);
  state.stayAwake(true);
  draw();
  try {
    if (video.webkitSupportsPresentationMode?.(MODE)) {
      video.webkitSetPresentationMode(MODE);
    } else if (document.pictureInPictureEnabled) {
      video.requestPictureInPicture().catch(() => {});
    } else {
      return; // the code is on the page as well
    }
    video.play().catch(() => {});
  } catch {
    // Pairing works without it, if the user is quick enough.
  }
}

export function closePicture(seconds = 0) {
  clearTimeout(ending);
  ending = setTimeout(() => {
    clearInterval(timer);
    timer = undefined;
    state.stayAwake(false);
    video.pause(); // first, or an iPhone opens its player
    if (video.webkitPresentationMode === MODE) video.webkitSetPresentationMode("inline");
    else if (document.pictureInPictureElement === video) document.exitPictureInPicture().catch(() => {});
  }, seconds * 1000);
}

export const pictureIsOpen = () => timer !== undefined && inPicture();

video.addEventListener("webkitpresentationmodechanged", () => {
  if (video.webkitPresentationMode === "fullscreen") video.webkitSetPresentationMode(MODE);
});

let pairing = false;
state.subscribe((now) => {
  const p = now.device?.pairing;
  if (p) {
    pairing = true;
    shown = p;
  } else if (pairing) {
    pairing = false;
    if (shown.state !== "paired") shown = { state: "failed", code: "" };
    closePicture(4);
  }
});
