// Talks to Icestore and keeps the page up to date.

import { notice } from "./ui.js";

const lost = () => current?.native ? "Icestore stopped responding. Reopen the app." :
  "Icestore is not running any more. Go to a-Shell, type icestore and press Return.";
const listeners = new Set();
let current = null;
let text = "";
let failures = 0;
let timer;
let awake = false; // goes on asking behind other apps

export async function api(method, path, body) {
  let reply;
  try {
    reply = await fetch("api/" + path, {
      method,
      signal: AbortSignal.timeout(body instanceof Blob ? 600000 : 30000),
      headers: body === undefined || body instanceof Blob ? {} : { "Content-Type": "application/json" },
      body: body === undefined || body instanceof Blob ? body : JSON.stringify(body),
    });
  } catch {
    throw new Error(lost());
  }
  const answer = await reply.json().catch(() => null);
  if (!reply.ok) throw new Error(answer?.error?.text ?? "Icestore could not do this.");
  return answer;
}

export const running = (task) => task.state === "running" || task.state === "asking";

async function refresh() {
  clearTimeout(timer);
  let next;
  try {
    next = await api("GET", "state");
  } catch {
    failures += 1;
    if (failures === 3) notice(lost(), 0);
  }
  if (next) {
    if (failures >= 3) notice("");
    failures = 0;
    const now = JSON.stringify(next);
    if (now !== text) {
      text = now;
      current = next;
      for (const f of listeners) f(current);
    }
  }
  clearTimeout(timer);
  if (!document.hidden || awake) timer = setTimeout(refresh, current?.tasks.some(running) ? 250 : 1000);
}

document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

export const state = {
  get now() { return current; },
  refresh,
  stayAwake(on) { awake = on; },
  // Calls f(state) now, if there is one, and after every change.
  subscribe(f) {
    listeners.add(f);
    if (current) f(current);
    return () => listeners.delete(f);
  },
};
