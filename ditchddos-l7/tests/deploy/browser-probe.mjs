// The Under Attack probe of load-test.sh: a real Chromium solving the challenge, once a second in a
// fresh browser context, so that every visit starts without a clearance. Prints one line in the
// format of loadgen, with the time to reach the page as the latency.
// Usage: node browser-probe.mjs CHROME URL MARKER SECONDS
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [chrome, url, marker, seconds] = process.argv.slice(2);
const host = new URL(url).hostname;
const browser = spawn(chrome, [
  "--headless=new", "--no-sandbox", "--remote-debugging-port=0", "--no-first-run",
  `--user-data-dir=${mkdtempSync(join(tmpdir(), "probe-"))}`, "--ignore-certificate-errors",
  `--host-resolver-rules=MAP ${host} ${process.env.TARGET ?? "192.0.2.1"}`, "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });

const wsUrl = await new Promise((resolve, reject) => {
  let text = "";
  browser.stderr.on("data", (chunk) => {
    text += chunk;
    const found = text.match(/DevTools listening on (ws:\/\/\S+)/);
    if (found) resolve(found[1]);
  });
  setTimeout(() => reject(new Error("Chromium did not start")), 30_000);
});
const ws = new WebSocket(wsUrl);
await new Promise((resolve) => ws.addEventListener("open", resolve, { once: true }));
let nextId = 0;
const pending = new Map();
ws.addEventListener("message", ({ data }) => {
  const message = JSON.parse(data);
  pending.get(message.id)?.(message);
  pending.delete(message.id);
});
const send = (method, params = {}, sessionId) => new Promise((resolve) => {
  const id = ++nextId;
  pending.set(id, (message) => resolve(message.result ?? {}));
  ws.send(JSON.stringify({ id, method, params, sessionId }));
});
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function visit() {
  const { browserContextId } = await send("Target.createBrowserContext");
  const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const started = Date.now();
  await send("Page.navigate", { url: `${url}?n=${started}` }, sessionId);
  let reached = false;
  while (!reached && Date.now() - started < 15_000) {
    await sleep(50);
    const reply = await send("Runtime.evaluate", { expression: "document.body?.innerText ?? ''", returnByValue: true }, sessionId);
    reached = String(reply.result?.value ?? "").includes(marker);
  }
  const elapsed = Date.now() - started;
  await send("Target.disposeBrowserContext", { browserContextId });
  return reached ? elapsed : null;
}

const until = Date.now() + Number(seconds) * 1000;
const times = [];
let errors = 0;
while (Date.now() < until) {
  const began = Date.now();
  const elapsed = await visit();
  if (elapsed === null) errors += 1;
  else times.push(elapsed);
  await sleep(Math.max(0, 1000 - (Date.now() - began)));
}
times.sort((a, b) => a - b);
const percentile = (share) => (times.length ? times[Math.min(times.length - 1, Math.floor(share * times.length))] : 0);
console.log(`answered=${times.length} errors=${errors} s200=${times.length} p50_ms=${percentile(0.5)} p99_ms=${percentile(0.99)}`);
ws.close();
browser.kill();
