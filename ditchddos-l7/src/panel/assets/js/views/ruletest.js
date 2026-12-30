import { api } from "../api.js";
import { el } from "../dom.js";
import { ruleCell } from "../explain.js";
import { countryName, duration } from "../format.js";
import { t } from "../i18n.js";
import { dropName } from "../presets.js";
import {
  advanced, button, CHALLENGE_TYPES, facts, field, header, input, notice, numberInput, panel, pill, segmented, select, table,
  textarea, toggle,
} from "../ui.js";

const BROWSER_HEADERS = [
  ["accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"],
  ["accept-language", "en-US,en;q=0.5"],
  ["accept-encoding", "gzip, deflate, br"],
  ["sec-fetch-dest", "document"],
  ["sec-fetch-mode", "navigate"],
  ["sec-fetch-site", "none"],
];
// [name, User-Agent, headers it sends besides]
const CLIENTS = {
  firefox: ["Firefox", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0", BROWSER_HEADERS],
  chrome: ["Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", BROWSER_HEADERS],
  safari: ["Safari (iPhone)", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1", BROWSER_HEADERS],
  curl: ["curl", "curl/8.14.1", [["accept", "*/*"]]],
  python: ["Python requests", "python-requests/2.32.4", [["accept", "*/*"]]],
  googlebot: ["Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", [["accept", "*/*"]]],
  gptbot: ["GPTBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", [["accept", "*/*"]]],
  sqlmap: ["sqlmap", "sqlmap/1.9#stable (https://sqlmap.org)", [["accept", "*/*"]]],
  none: [t("No User-Agent"), "", []],
  own: [t("Own User-Agent"), "", BROWSER_HEADERS],
};
const LAYERS = {
  packet: t("Packet filter (XDP)"),
  ban: t("Bans"),
  domain: t("Domain"),
  protocol: t("Protocol and TLS"),
  expression: t("Expression rules"),
  network: t("Addresses, countries and operators"),
  api: t("API protection"),
  crs: "OWASP CRS",
  bots: t("Bots"),
  path: t("Paths and attack patterns"),
  rate: t("Rate limit"),
  under_attack: t("Under Attack mode"),
  signatures: t("Attack signatures"),
  pentest: t("Pentest guard"),
  decoy: t("Decoys"),
  access: t("Access gate"),
  redirect: t("Redirects"),
  waiting_room: t("Waiting room"),
  body: t("Request body"),
  login: t("Sign-in protection"),
  backend: t("Site"),
  waf: "WAF",
};

const challengeName = (kind) => CHALLENGE_TYPES.find(([value]) => value === kind)?.[1] ?? kind;

// [kind of pill, words] for what a step does.
function result(step) {
  switch (step.action) {
    case "allow": return ["good", t("Allowed, later checks are skipped")];
    case "challenge":
      if (step.layer === "packet") return ["good", t("Passes after a SYN cookie")];
      return step.solved
        ? ["good", t("Challenge already solved")]
        : ["warn", t("Challenge: {type}", { type: challengeName(step.challenge) })];
    case "drop": return ["bad", step.status ? t("Blocked with {status}", { status: step.status }) : t("Blocked")];
    case "ban": return ["bad", t("Blocked, and banned for {time}", { time: duration(step.ban_secs) })];
    case "redirect": return ["warn", t("Redirected with {status}", { status: step.status })];
    case "sign_in": return ["warn", t("Has to sign in first")];
    case "queue": return ["warn", t("Waits when the site is full")];
    default: return step.layer === "backend" ? ["good", t("Gets through")] : ["idle", t("No objection")];
  }
}

function verdict(report) {
  const { outcome } = report;
  const allowed = report.steps.find((step) => step.action === "allow" && !step.skipped);
  const [kind, words] = result(outcome);
  const why = outcome.layer === "backend"
    ? allowed ? t("A rule lets it past every later check.") : t("No rule stops it.")
    : t("Decided by: {layer}", { layer: LAYERS[outcome.layer] });
  return el(
    "div",
    el(`div.rule-verdict.rule-verdict-${kind}`, el("strong", words), el("span", why)),
    outcome.rule || allowed?.rule ? facts([[t("Rule"), ruleCell(outcome.rule ?? allowed.rule)]]) : "",
  );
}

function detail(step) {
  if (step.layer === "packet") return step.action === "drop" ? dropName(step.detail) : "";
  if (step.rule) return ruleCell(step.rule);
  return step.detail ? el("span.mono", step.detail) : "";
}

function report(answer) {
  const about = [
    [t("Domain"), answer.domain ?? t("Not configured here")],
    [t("Client"), el("span.mono", answer.client_ip)],
    [t("Country"), answer.country ? countryName(answer.country) : t("Unknown")],
    ["ASN", answer.asn ?? t("Unknown")],
  ];
  if (answer.agent.length) about.push([t("Recognized as"), answer.agent.join(", ")]);
  if (answer.under_attack) about.push([t("Under Attack mode"), t("On")]);
  return [
    panel(
      t("Result"),
      null,
      el(
        "div.rule-report",
        answer.paused ? notice("warn", t("The protection is paused"), t("Every request gets through until it is turned on again.")) : "",
        verdict(answer),
        answer.changes.length
          ? el("div", el("h3.subhead", t("Over the series")), table([
            { title: t("From request"), cell: (change) => String(change.request) },
            { title: t("Result"), cell: (change) => pill(...result(change.step)) },
            { title: t("Rule"), cell: (change) => detail(change.step) },
          ], answer.changes))
          : "",
        answer.observed.length
          ? el("div", el("h3.subhead", t("Would stop it, but only observes")), answer.observed.map((rule) => ruleCell(rule)))
          : "",
        facts(about),
      ),
    ),
    panel(
      t("Step by step"),
      t("In the order the checks run. The faded ones were not reached; they show what they would have said."),
      table([
        { title: t("Check"), cell: (step) => el(`span${step.skipped ? ".rule-skipped" : ""}`, step.decided ? el("strong", LAYERS[step.layer]) : LAYERS[step.layer]) },
        { title: t("Result"), cell: (step) => el(`span${step.skipped ? ".rule-skipped" : ""}`, pill(...result(step))) },
        { title: t("Rule"), cell: detail },
      ], answer.steps),
      el("p.hint", t("Not included: checks that depend on what a client did before, such as adaptive protection, scan protection and API request limits.")),
    ),
  ];
}

const parseHeaders = (text) => text.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
  const at = line.indexOf(":");
  if (at < 1) throw new Error(t("“{line}” is not a header. Write one per line, as Name: value.", { line }));
  return [line.slice(0, at).trim(), line.slice(at + 1).trim()];
});

export async function render(root) {
  let first = "";
  try {
    first = (await api.domains()).map(({ domain }) => domain.domain).find((name) => !name.includes("*")) ?? "";
  } catch {
    // The form works without a suggestion.
  }
  const draft = {
    client_ip: "", url: `https://${first || "example.com"}/`, client: "firefox", agent: "", method: "GET", http_version: "2",
    headers: "", body: "", ja4: "", requests: 1, under_attack: false, solved: false,
  };
  const results = el("div.rule-results", { "aria-live": "polite" });
  const agent = el("div");
  const drawAgent = () => agent.replaceChildren(draft.client === "own"
    ? field("User-Agent", input(draft.agent, (value) => { draft.agent = value; }, { class: "input mono" }))
    : "");

  const run = async () => {
    const [, name, own] = CLIENTS[draft.client];
    const extra = parseHeaders(draft.headers);
    const given = new Set(extra.map(([key]) => key.toLowerCase()));
    const userAgent = draft.client === "own" ? draft.agent.trim() : name;
    const headers = [...(userAgent ? [["user-agent", userAgent]] : []), ...own].filter(([key]) => !given.has(key));
    let url = draft.url.trim();
    if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
    const answer = await api.testRules({
      client_ip: draft.client_ip.trim(),
      url,
      method: draft.method,
      http_version: /^http:/i.test(url) ? "1.1" : draft.http_version,
      headers: [...headers, ...extra],
      body: draft.body,
      ja4: draft.ja4.trim() || undefined,
      requests: draft.requests,
      under_attack: draft.under_attack,
      solved: draft.solved,
    });
    results.replaceChildren(...report(answer));
  };
  let form;
  const submit = button(t("Test"), async () => {
    if (form.reportValidity()) await run();
  }, { kind: "primary", name: "bx-play" });
  submit.type = "submit";

  form = el(
    "form.rule-form",
    { onsubmit: (event) => event.preventDefault() },
    el(
      "div.field-grid",
      field(t("Client's IP address"), input(draft.client_ip, (value) => { draft.client_ip = value; }, { class: "input mono", placeholder: "1.2.3.4", required: true })),
      field("URL", input(draft.url, (value) => { draft.url = value; }, { class: "input mono", placeholder: "https://api.example.com/admin", required: true })),
      field(t("Client"), select(draft.client, Object.entries(CLIENTS).map(([key, [label]]) => [key, label]), (value) => { draft.client = value; drawAgent(); })),
    ),
    agent,
    toggle(draft.under_attack, (value) => { draft.under_attack = value; }, t("As if Under Attack mode were on")),
    toggle(draft.solved, (value) => { draft.solved = value; }, t("The client solved its challenge")),
    advanced(
      t("More about the request"),
      el(
        "div.field-grid",
        field(t("Method"), select(draft.method, ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((name) => [name, name]), (value) => { draft.method = value; })),
        field(t("HTTP version"), segmented(draft.http_version, [["1.1", "1.1"], ["2", "2"], ["3", "3"]], (value) => { draft.http_version = value; }, t("HTTP version"))),
        field(t("Requests in a row"), numberInput(draft.requests, (value) => { draft.requests = value; }, { min: 1, max: 5000 }), t("Shows when the rate limits step in.")),
        field("JA4", input(draft.ja4, (value) => { draft.ja4 = value; }, { class: "input mono", placeholder: "t13d1516h2_8daaf6152771_02713d6af862" }), t("The TLS fingerprint, if you have a rule about it.")),
      ),
      field(t("More headers"), textarea(draft.headers, (value) => { draft.headers = value; }, { rows: 3, spellcheck: "false", placeholder: "Referer: https://example.org/\nCookie: a=b" }), t("One per line, as Name: value.")),
      field(t("Body"), textarea(draft.body, (value) => { draft.body = value; }, { rows: 3, spellcheck: "false" }), t("Add a Content-Type header, so that the filters know how to read it.")),
    ),
    el("div.row-actions", submit),
  );
  root.append(
    header(t("Rule test"), t("Describe a request and see what the saved settings would do with it. Nothing is sent, counted or banned.")),
    panel(
      t("The request"),
      null,
      form,
    ),
    results,
  );
  return null;
}
