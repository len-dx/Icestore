// Shows the pairing code over Settings, in Picture in Picture. That also keeps a-Shell running there.
//
// What iOS needs: Picture in Picture is asked for before play(), both directly in the tap (otherwise the
// video opens full screen); the video element stays rendered; the picture changes all the time.

import { state } from "./state.js";

const MODE = "picture-in-picture";
const canvas = document.getElementById("pipcv");
const pen = canvas.getContext("2d");
const video = document.getElementById("pipvid");
video.muted = true;
video.playsInline = true;
video.setAttribute("playsinline", "");
video.setAttribute("webkit-playsinline", "");
video.setAttribute("autopictureinpicture", "");
video.setAttribute("aria-hidden", "true");
video.tabIndex = -1;

let shown = { state: "announcing", code: "" };
let pipWanted = false;
let pipShown = false;
let pipSeen = false;
let pipSince = 0;
let pipTick = 0;
let ending;
let blink = false;

const LINES = {
  announcing: ["Open Settings, Privacy & Security,", "Developer Mode, then tap Pair"],
  connected: ["Starting pairing…", "Keep Icestore open"],
  wrong_code: ["That was not the code", "Tap Pair with Icestore again"],
  paired: ["Paired", "Go back to Icestore"],
  cancelled: ["Pairing cancelled", "Go back to Icestore"],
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
    pen.fillText(shown.code.slice(0, 3) + " " + shown.code.slice(3), 320, 270);
  } else {
    pen.font = "600 36px -apple-system, system-ui, sans-serif";
    (LINES[shown.state] ?? LINES.announcing).forEach((line, i) => pen.fillText(line, 320, 158 + i * 58));
  }
  blink = !blink; // without a change no new frame is sent
  pen.fillStyle = blink ? "#0d1a22" : "#0d1a23";
  pen.fillRect(canvas.width - 1, canvas.height - 1, 1, 1);
}

draw();
if (canvas.captureStream) video.srcObject = canvas.captureStream(8);

// Draw 4x/s while wanted; 1x/s otherwise so the video is ready when tapped.
setInterval(() => {
  if (pipWanted || ++pipTick % 4 === 0) draw();
}, 250);

const inPicture = () =>
  pipShown || video.webkitPresentationMode === MODE || document.pictureInPictureElement === video;

function toPip() {
  try {
    if (video.webkitSupportsPresentationMode?.(MODE)) {
      video.webkitSetPresentationMode(MODE);
      return true;
    }
    if (document.pictureInPictureEnabled && video.requestPictureInPicture) {
      video.requestPictureInPicture().catch(() => {});
      return true;
    }
  } catch {
    // Pairing works without it, if the user is quick enough.
  }
  return false;
}

function keepPlaying() {
  if (pipWanted && inPicture() && video.paused) video.play().catch(() => {});
}

// Call directly in a tap, before anything is awaited.
export function openPicture() {
  clearTimeout(ending);
  ending = undefined;
  shown = state.now?.device?.pairing ?? { state: "announcing", code: "" };
  pipWanted = true;
  pipSince = Date.now();
  pipSeen = false;
  state.stayAwake(true);
  draw();
  if (!toPip()) return; // the code is on the page as well
  video.play().catch(() => {});
}

export function closePicture(seconds = 0) {
  clearTimeout(ending);
  ending = setTimeout(() => {
    ending = undefined;
    if (!pipWanted) return;
    pipWanted = false;
    state.stayAwake(false);
    video.pause(); // first, or an iPhone opens its player
    try {
      if (video.webkitPresentationMode === MODE) video.webkitSetPresentationMode("inline");
      else if (document.pictureInPictureElement === video) document.exitPictureInPicture().catch(() => {});
    } catch {
      // Ignore exit errors.
    }
  }, seconds * 1000);
}

export const pictureIsOpen = () => pipWanted && inPicture();

video.addEventListener("enterpictureinpicture", () => { pipShown = pipSeen = true; });
video.addEventListener("leavepictureinpicture", () => { pipShown = false; });
video.addEventListener("webkitpresentationmodechanged", () => {
  const mode = video.webkitPresentationMode;
  pipShown = mode === MODE;
  if (pipShown) pipSeen = true;
  if (mode === "fullscreen") {
    if (pipWanted) toPip();
    else video.webkitSetPresentationMode("inline");
  }
});
video.addEventListener("pause", () => setTimeout(keepPlaying, 50));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    keepPlaying();
    setTimeout(keepPlaying, 500);
  }
});
setInterval(() => {
  if (!pipWanted) return;
  if (video.webkitPresentationMode !== undefined) pipShown = video.webkitPresentationMode === MODE;
  keepPlaying();
}, 1000);

let pairing = false;
state.subscribe((now) => {
  const p = now.device?.pairing;
  if (p) {
    pairing = true;
    clearTimeout(ending);
    ending = undefined;
    shown = p;
  } else if (pairing) {
    pairing = false;
    shown = { state: now.device.pairing_result ?? (shown.state === "paired" ? "paired" : "failed"), code: "" };
    draw();
    if (pipWanted) {
      const wait = Math.max(0, 4 - (Date.now() - pipSince) / 1000);
      closePicture(Math.max(4, wait));
    }
  }
});
