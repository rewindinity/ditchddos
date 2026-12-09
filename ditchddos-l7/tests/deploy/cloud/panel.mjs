// Drives the first-run setup wizard and then every panel view in a real browser, recording console
// errors, CSP violations, page errors and failed requests.
//   node panel.mjs chromium|firefox SETUP_URL TOKEN OUTDIR [setup|panel] [PANEL_URL]
import { chromium, firefox } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";

const [engine, setupUrl, token, out, mode = "setup", panelArg] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const PASSWORD = "audit-panel-password-123";
const issues = [];
// Known and reported: /api/logs answers 409 while telemetry is off (prod-audit.md PA-12).
// Over HTTP/2 Chromium has no reason phrase to print, so the console line ends in "409 ()".
const KNOWN = [/409 GET .*\/api\/logs\?/, /status of 409 \((Conflict)?\)/];
const note = (kind, text) => {
  if (KNOWN.some((pattern) => pattern.test(text))) { console.log(`known ${kind}: ${text}`); return; }
  issues.push({ kind, text });
  console.log(`${kind}: ${text}`);
};

const browser = await (engine === "firefox" ? firefox : chromium).launch();
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1366, height: 900 } });
await context.addInitScript(() => {
  document.addEventListener("securitypolicyviolation", (e) =>
    console.error(`CSP violation: ${e.violatedDirective} blocked ${e.blockedURI} at ${e.sourceFile}:${e.lineNumber}`));
});
const page = await context.newPage();
page.on("console", (m) => { if (m.type() === "error") note("console", m.text()); });
page.on("pageerror", (e) => note("pageerror", e.message));
page.on("requestfailed", (r) => {
  const failure = r.failure()?.errorText ?? "";
  if (!/ERR_ABORTED|NS_BINDING_ABORTED/.test(failure)) note("requestfailed", `${r.url()} ${failure}`);
});
page.on("response", (r) => { if (r.status() >= 400) note("http", `${r.status()} ${r.request().method()} ${r.url()}`); });

async function shot(name) { await page.screenshot({ path: `${out}/${engine}-${name}.png`, fullPage: true }); }
async function heading() { return (await page.locator("h1").first().textContent({ timeout: 10000 }))?.trim(); }

async function fillEmpty(selector, value) {
  for (const box of await page.locator(selector).all()) {
    if (await box.isVisible() && !(await box.inputValue())) await box.fill(value);
  }
}

let panelUrl = panelArg;
if (mode === "setup") {
  await page.goto(`${setupUrl}/?token=${token}`);
  for (let step = 0; step < 16; step += 1) {
    const title = await heading();
    console.log(`step ${step}: ${title}`);
    await shot(`setup-${step}`);
    if (/finished/i.test(title)) break;
    if (/panel address/i.test(title)) await fillEmpty("input[type=text]:not([readonly])", "198.51.100.15");
    if (/panel tls/i.test(title)) {
      const selfSigned = page.getByRole("button", { name: /self-signed/i }).or(page.getByLabel(/self-signed/i));
      if (await selfSigned.count()) await selfSigned.first().click();
    }
    if (/admin/i.test(title)) {
      await fillEmpty("input[type=password]", PASSWORD);
      await fillEmpty("input[type=text]", "admin");
    }
    if (/first protected domain/i.test(title)) {
      const boxes = await page.locator("input[type=text], input:not([type])").all();
      for (const box of boxes) {
        const hint = `${await box.getAttribute("placeholder")}`;
        if (!(await box.isVisible()) || (await box.inputValue())) continue;
        if (/http/i.test(hint)) await box.fill("http://127.0.0.1:8080");
        else if (/example|domain/i.test(hint)) await box.fill("site.test");
      }
    }
    const next = page.getByRole("button", { name: /^(Next|Write and start)$/ });
    await next.click();
    await page.waitForTimeout(800);
    const error = (await page.locator("[role=alert]").allTextContents()).join(" ").trim();
    if (error) note("setup-error", `${title}: ${error}`);
    if (error && (await heading()) === title) { await shot(`setup-${step}-error`); break; }
  }
  await shot("setup-done");
  const link = page.locator("a[href^='https://']").first();
  if (await link.count()) panelUrl = await link.getAttribute("href");
  console.log(`panel url: ${panelUrl}`);
  writeFileSync(`${out}/panel-url`, panelUrl ?? "");
}

if (panelUrl) {
  const local = panelUrl.replace(/^https:\/\/[^/]+/, setupUrl);
  for (let i = 0; i < 30; i += 1) {
    try { await page.goto(local, { timeout: 5000 }); break; } catch { await page.waitForTimeout(2000); }
  }
  await shot("login");
  await page.locator("input[type=password]").first().waitFor({ timeout: 20000 });
  await page.locator("input:not([type=password]):visible").first().fill("admin");
  await page.locator("input[type=password]").first().fill(PASSWORD);
  await page.getByRole("button", { name: /sign in|log in/i }).first().click();
  await page.locator("#sidebar").waitFor({ timeout: 20000 });
  const views = ["overview", "domains", "ipsets", "threats", "xdp", "certificates", "check", "analytics",
    "reports", "activity", "notifications", "backup", "settings", "account"];
  const domainViews = ["overview", "endpoint", "ssl", "cache", "waf", "challenge", "api", "edge", "logs", "settings"];
  const routes = [...views.map((v) => `#/${v}`), ...domainViews.map((v) => `#/d/site.test/${v}`)];
  for (const route of routes) {
    const before = issues.length;
    await page.evaluate((r) => { location.hash = r; }, route);
    await page.waitForTimeout(1500);
    await shot(`view-${route.replace(/[#/]+/g, "_")}`);
    const text = (await page.locator("#content").textContent()) ?? "";
    if (text.trim().length < 20) note("empty-view", route);
    console.log(`view ${route}: ${issues.length - before} new issue(s)`);
  }
}
writeFileSync(`${out}/${engine}-issues.json`, JSON.stringify(issues, null, 2));
console.log(`issues: ${issues.length}`);
await browser.close();
