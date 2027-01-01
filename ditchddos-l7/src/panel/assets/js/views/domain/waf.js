import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import { count } from "../../format.js";
import {
  button,
  durationInput,
  field,
  fold,
  groupTitle,
  input,
  ja4Stack,
  linesInput,
  matrixRow,
  notice,
  numberInput,
  panel,
  section,
  select,
  table,
  toast,
  toggle,
  verdictControl,
} from "../../ui.js";
import { countryLabel, countrySearch } from "../../countries.js";
import { accessRules, fetchCountry } from "./accessrules.js";
import { domainEditor } from "./common.js";
import { securityLevel } from "./level.js";
import { expressionSection, modeSwitch, useAgentCategories } from "./expressions.js";
import { loginSection } from "./login.js";
import { domainAdaptive } from "../adaptive.js";
import { domainPentest } from "../pentest.js";
import { t } from "../../i18n.js";

// Filled by render from /api/agents: categories without an action field of their own.
let agentCategories = [];

export const AGENT_CATEGORY_NAMES = {
  uptime_monitor: t("Uptime monitors, by User-Agent"),
  other_bot: t("Other known crawlers"),
};
const agentLabel = (name) => AGENT_CATEGORY_NAMES[name] ?? name;

const MATCH_TYPES = [["exact", t("Exact")], ["prefix", t("Prefix")], ["regex", t("Regex")]];
const UA_MATCH = [["contains", t("Contains")], ["exact", t("Exact")], ["regex", t("Regex")]];
const RATE_KEYS = [
  ["client_ip", t("Client IP")],
  ["network", t("Network (/24, /48)")],
  ["asn", "ASN"],
  ["ja4", "JA4"],
  ["http2_fingerprint", t("HTTP/2 fingerprint")],
  ["cookie", "Cookie"],
  ["header", t("Header")],
];
const SOFT = ["challenge", "js", "captcha", "drop"];

function newRuleId(rules, prefix) {
  const used = new Set(rules.map((rule) => rule.id));
  for (let index = 1; ; index += 1) {
    const id = `${prefix}-${index}`;
    if (!used.has(id)) return id;
  }
}

function removeButton(label, onRemove) {
  return button("", async () => onRemove(), { name: "bx-x", title: label, kind: "quiet" });
}

function listsSection(waf, touch) {
  const set = (key) => (values) => {
    waf[key] = values;
    touch();
  };
  return section(
    t("Allow and block lists"),
    t("One IP or subnet per line. An allowed address skips every rule on this page; a blocked one is refused before any of them."),
    el(
      "div.field-grid",
      field(t("Always allow"), linesInput(waf.ip_whitelist, set("ip_whitelist"), { class: "input mono", rows: 6, placeholder: "203.0.113.10\n198.51.100.0/24\nset:office-vpn" }), t("An address, a prefix, or set:NAME for one of your IP sets.")),
      field(t("Always block"), linesInput(waf.ip_blacklist, set("ip_blacklist"), { class: "input mono", rows: 6, placeholder: "set:known-bad" }), t("The same forms as Always allow.")),
    ),
  );
}

// A name-to-action map as matrix rows, with a menu that adds a name not used yet.
function ruleMapRows(rules, names, touch, { addLabel, emptyHint, labelOf = (name) => name, adder }) {
  const holder = el("div.matrix");
  const draw = () => {
    clear(holder);
    for (const name of Object.keys(rules).sort()) {
      holder.append(
        matrixRow(
          labelOf(name),
          null,
          el(
            "div.matrix-controls",
            verdictControl(rules[name], (value) => {
              rules[name] = value;
              touch();
            }, t("Action for {name}", { name })),
            removeButton(t("Remove the rule for {name}", { name }), () => {
              delete rules[name];
              draw();
              touch();
            }),
          ),
        ),
      );
    }
    const unused = names.filter((name) => !(name in rules));
    if (adder) {
      holder.append(el("div.matrix-row", adder((name) => {
        rules[name] = "drop";
        draw();
        touch();
      })));
    } else if (unused.length > 0) {
      holder.append(
        el(
          "div.matrix-row",
          select("", [["", addLabel], ...unused.map((name) => [name, labelOf(name)])], (value) => {
            if (!value) return;
            rules[value] = "drop";
            draw();
            touch();
          }, { "aria-label": addLabel }),
        ),
      );
    } else if (names.length === 0) {
      holder.append(el("p.hint", emptyHint));
    }
  };
  draw();
  return holder;
}

function networkGroup(waf, sets, touch) {
  waf.asn_rules ??= {};
  const countries = sets.filter((set) => set.category === "geoip").map((set) => set.name);
  const asns = sets
    .filter((set) => set.category === "asn")
    .map((set) => (set.name.startsWith("group-") ? `group:${set.name.slice(6)}` : set.name));
  const malicious = sets.filter((set) => set.category === "malicious");
  const feeds = new Set(malicious.filter((set) => set.feed).map((set) => set.name));
  const loaded = new Set(countries);

  return [
    groupTitle(t("Network and geo"), t("Decided from the address alone: countries, AS networks and IP lists.")),
    panel(
      t("Countries"),
      t("From the country sets under IP sets. A visitor from a country without a rule gets the action for every other country."),
      ruleMapRows(waf.geoip_rules, countries, touch, {
        labelOf: countryLabel,
        adder: (add) => countrySearch((code) => {
          add(code);
          if (!loaded.has(code)) fetchCountry(code, loaded);
        }, {
          exclude: () => Object.keys(waf.geoip_rules),
          note: (code) => (loaded.has(code) ? "" : t("fetched from RIPEstat")),
          placeholder: t("Add a country by name or code"),
        }),
      }),
      el("div.matrix", matrixRow(t("Every other country"), null, verdictControl(waf.geoip_default_action, (value) => {
        waf.geoip_default_action = value;
        touch();
      }, t("Action for every other country")))),
    ),
    panel(
      t("Networks by AS"),
      t("From the ASN sets and groups under IP sets. The most specific announcement decides."),
      ruleMapRows(waf.asn_rules, asns, touch, {
        addLabel: t("Add an AS or group"),
        emptyHint: t("Add ASN sets under IP sets first."),
      }),
    ),
    panel(
      t("Bad networks and your IP sets"),
      t("Threat feeds update on their own schedule; your sets are files you uploaded. A list without its own row gets the default."),
      ruleMapRows(waf.malicious_rules, malicious.map((set) => set.name), touch, {
        addLabel: t("Add a list"),
        emptyHint: t("Add a threat feed or upload a list under IP sets first."),
        labelOf: (name) => (feeds.has(name) ? t("{name}, threat feed", { name }) : t("{name}, your set", { name })),
      }),
      el(
        "div.matrix",
        matrixRow(t("Any other listed network"), null, verdictControl(waf.malicious_ipset_action, (value) => {
          waf.malicious_ipset_action = value;
          touch();
        }, t("Default action for listed networks"))),
      ),
      field(t("Default ban length"), durationInput(waf.full_drop_ban_secs, (value) => {
        waf.full_drop_ban_secs = value;
        touch();
      }), t("For every Block + ban without a length of its own, on this page.")),
    ),
  ];
}

function customAgents(bots, touch) {
  bots.custom_user_agents ??= [];
  const holder = el("div.matrix");
  const draw = () => {
    const rules = bots.custom_user_agents;
    holder.replaceChildren(
      ...rules.map((rule) =>
        el(
          "div.matrix-row",
          el(
            "div.action-control",
            select(rule.match_type ?? "contains", UA_MATCH, (value) => { rule.match_type = value; touch(); }, { "aria-label": t("Match type") }),
            input(rule.pattern, (value) => { rule.pattern = value; touch(); }, {
              class: "input mono",
              placeholder: "BadBot/1.0",
              "aria-label": t("User-Agent pattern"),
            }),
          ),
          el(
            "div.matrix-controls",
            verdictControl(rule.action, (value) => { rule.action = value; touch(); }, rule.pattern ? t("Action for {name}", { name: rule.pattern }) : t("Action for this User-Agent")),
            removeButton(t("Remove this User-Agent rule"), () => {
              bots.custom_user_agents = rules.filter((other) => other !== rule);
              draw();
              touch();
            }),
          ),
        ),
      ),
      el(
        "div.matrix-row",
        button(t("Add User-Agent rule"), async () => {
          rules.push({ id: newRuleId(rules, "ua"), pattern: "", match_type: "contains", action: "drop" });
          draw();
          touch();
        }, { name: "bx-plus" }),
      ),
    );
  };
  draw();
  return holder;
}

// Lists JA4 entries with the TLS stack that is actually compared.
function ja4List(entries, onChange, { rows = 4, label }) {
  const stacks = el("ul.ja4-stacks");
  const drawStacks = (values) => {
    stacks.replaceChildren(
      ...values.map((entry) => el("li", el("span.mono", ja4Stack(entry)), entry !== ja4Stack(entry) && el("span.hint", t(" from {entry}", { entry })))),
    );
  };
  drawStacks(entries);
  return el(
    "div.ja4-list",
    field(label, linesInput(entries, (values) => {
      drawStacks(values);
      onChange(values);
    }, { class: "input mono", rows, spellcheck: "false" }), t("A full JA4 or just its b_c part, one per line. Only the TLS stack (b_c) is compared.")),
    stacks,
  );
}

function ja4Section(waf, touch, shared) {
  const draft = { fingerprints: [...shared.ja4_tool_fingerprints] };
  return section(
    t("JA4 tool fingerprints"),
    t("A client claiming to be a browser while its TLS handshake matches one of these is a JA4 mismatch. Built-in tools are always included."),
    ja4List(waf.anti_bot.ja4_tool_fingerprints, (values) => {
      waf.anti_bot.ja4_tool_fingerprints = values;
      touch();
    }, { label: t("For this domain") }),
    // Without the list that is saved now, saving would replace it with an empty one.
    shared.loaded && ja4List(draft.fingerprints, (values) => { draft.fingerprints = values; }, { label: t("For every domain") }),
    shared.loaded && button(t("Save the list for every domain"), async () => {
      const saved = await api.updateJa4(draft.fingerprints);
      shared.ja4_tool_fingerprints = saved.ja4_tool_fingerprints;
      toast(t("Saved the JA4 list for every domain"));
    }, { name: "bx-save" }),
  );
}

function botsGroup(waf, sets, touch, shared) {
  const bots = waf.anti_bot;
  bots.unverified_crawler_action ??= "pass";
  const knownBots = sets.some((set) => set.category === "bots");
  const rows = [
    ["crawlers_action", t("Search crawlers"), t("Googlebot, Bingbot and the like, by User-Agent")],
    ["unverified_crawler_action", t("Fake search crawlers"), knownBots
      ? t("Claims to be a crawler from outside every Known bots set")
      : t("Needs a Known bots set under IP sets; until then nobody matches")],
    ["scanners_action", t("Malicious User-Agents"), t("Scanners such as sqlmap, nuclei and nikto")],
    ["seo_action", t("SEO tools"), "AhrefsBot, SemrushBot"],
    ["ai_scrapers_action", t("AI scrapers"), "GPTBot, ClaudeBot, Bytespider"],
    ["cli_tools_action", t("Command-line tools"), "curl, wget, python-requests"],
    ["ja4_mismatch_action", t("JA4 mismatch"), t("Claims to be a browser, but its TLS says otherwise")],
  ];
  return [
    groupTitle(t("Automated threats"), t("Recognized from the User-Agent and the TLS fingerprint.")),
    panel(
      t("Bots"),
      null,
      el(
        "div.matrix",
        rows.map(([key, label, hint]) =>
          matrixRow(label, hint, verdictControl(bots[key], (value) => {
            bots[key] = value;
            touch();
          }, t("Action for {label}", { label }))),
        ),
      ),
    ),
    fold(
      t("More bot rules"),
      t("Other bot categories, your own User-Agent rules and TLS fingerprints."),
      panel(
      t("Other User-Agent categories"),
      t("Uptime monitors, other known crawlers and the categories you add under IP sets, User-Agent sets. A category without a row passes. A User-Agent is easy to fake, so allow by address where you can."),
      ruleMapRows(bots.agent_rules ??= {}, agentCategories, touch, {
        addLabel: t("Add a category"),
        emptyHint: t("Add User-Agent sets under IP sets first."),
        labelOf: agentLabel,
      }),
    ),
    panel(
      t("Custom User-Agents"),
      t("Checked before the categories above, in order; the first match decides. Allow here exempts a client from them."),
      customAgents(bots, touch),
    ),
    ja4Section(waf, touch, shared),
    ),
  ];
}

// An inspection filter: on or off, its action, and where it looks.
function inspectionRow(name, hint, config, touch, extra = []) {
  const set = (key) => (value) => {
    config[key] = value;
    touch();
  };
  const options = el(
    "details.ua-limits",
    el("summary", t("Where it looks")),
    el(
      "div.toggle-list",
      "inspect_path" in config && toggle(config.inspect_path, set("inspect_path"), t("The path")),
      toggle(config.inspect_query, set("inspect_query"), t("Query parameters")),
      toggle(config.inspect_cookies, set("inspect_cookies"), t("Cookies"), t("Off by default: some sites keep such values in cookies.")),
    ),
    field(
      t("Form bodies up to (bytes)"),
      numberInput(config.inspect_form_body_bytes, set("inspect_form_body_bytes"), { max: 1048576, step: 1024 }),
      t("0 leaves bodies alone. Above 0, that much of each form body is held back and checked before it reaches the backend."),
    ),
    extra,
  );
  return el(
    "div.matrix-row",
    el("div.matrix-name", toggle(config.enabled, set("enabled"), name, hint)),
    verdictControl(config.action, set("action"), t("Action for {name}", { name })),
    el("div", { class: "matrix-options" }, options),
  );
}

function pathRules(waf, touch) {
  const filter = waf.path_filter;
  const holder = el("div");
  const draw = () => {
    clear(holder);
    if (filter.custom_rules.length > 0) {
      const frame = table(
        [
          {
            title: t("Path"),
            cell: (rule) => el(
              "div.action-control",
              select(rule.match_type, MATCH_TYPES, (value) => { rule.match_type = value; touch(); }, { "aria-label": t("Match type") }),
              input(rule.pattern, (value) => { rule.pattern = value; touch(); }, {
                class: "input mono",
                "aria-label": t("Path pattern"),
                placeholder: "/admin/",
              }),
            ),
          },
          {
            title: t("Allowed from"),
            cell: (rule) => input(rule.allowed_sources.join(", "), (value) => {
              rule.allowed_sources = value.split(",").map((entry) => entry.trim()).filter(Boolean);
              touch();
            }, { placeholder: "PL.cidr, 192.0.2.0/24", "aria-label": t("Allowed sources") }),
          },
          {
            title: t("Everyone else"),
            cell: (rule) => verdictControl(rule.action, (value) => { rule.action = value; touch(); }, t("Action for other sources")),
          },
          {
            title: "",
            cell: (rule) => removeButton(t("Remove this rule"), () => {
              filter.custom_rules = filter.custom_rules.filter((other) => other !== rule);
              draw();
              touch();
            }),
          },
        ],
        filter.custom_rules,
      );
      frame.classList.add("table-sticky");
      holder.append(frame);
    }
    holder.append(
      button(t("Add path rule"), async () => {
        filter.custom_rules.push({
          id: newRuleId(filter.custom_rules, "path"),
          match_type: "prefix",
          pattern: "",
          allowed_sources: [],
          action: "drop",
        });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
  };
  draw();
  return holder;
}

function inspectionGroup(view, touch) {
  const { waf } = view.domain;
  const filter = waf.path_filter;
  filter.sqli ??= { enabled: false, action: "drop", inspect_path: true, inspect_query: true, inspect_cookies: false, inspect_form_body_bytes: 0 };
  filter.xss ??= { enabled: false, action: "drop", inspect_path: true, inspect_query: true, inspect_cookies: false, inspect_form_body_bytes: 0 };
  const counts = view.lfi_counts ?? {};
  const lfiCounts = t("Matched since start: {traversal} traversal, {target} target file, {wrapper} stream wrapper, {nul} NUL byte.", { traversal: count(counts["lfi-traversal"] ?? 0), target: count(counts["lfi-target"] ?? 0), wrapper: count(counts["lfi-wrapper"] ?? 0), nul: count(counts["lfi-nul"] ?? 0) });

  return [
    groupTitle(t("Request inspection"), t("Looks inside the path, parameters, cookies and form bodies, through every encoding a backend might decode.")),
    panel(
      t("Filters"),
      null,
      el(
        "div.matrix",
        el(
          "div.matrix-row",
          el("div.matrix-name", toggle(filter.builtin_security_filters, (value) => {
            filter.builtin_security_filters = value;
            touch();
          }, t("Malicious paths"), t("Traversal, over-encoding and files such as /.env and /.git"))),
          verdictControl(filter.builtin_action, (value) => {
            filter.builtin_action = value;
            touch();
          }, t("Action for malicious paths")),
        ),
        inspectionRow(t("File inclusion (LFI)"), lfiCounts, filter.lfi, touch, [
          field(
            t("Extra files to protect"),
            linesInput(filter.lfi.extra_targets, (values) => { filter.lfi.extra_targets = values; touch(); }, { placeholder: "/srv/app/config/secrets.yml", class: "input mono" }),
            t("One path per line. They join the built-in list of system files."),
          ),
        ]),
        inspectionRow(t("SQL injection (SQLi)"), t("Tautologies, UNION SELECT, stacked and time-based queries"), filter.sqli, touch),
        inspectionRow(t("Cross-site scripting (XSS)"), t("Script tags, event handlers, javascript: URLs"), filter.xss, touch),
      ),
    ),
    panel(
      t("Custom path rules"),
      t("Who may reach a path. Sources may be addresses, IP sets, AS<n> or group:<name>; everyone else gets the action."),
      pathRules(waf, touch),
    ),
  ];
}

function pathRateRules(limit, touch) {
  const holder = el("div");
  const draw = () => {
    const rules = limit.path_rules;
    const number = (rule, key, label) =>
      numberInput(rule[key], (value) => { rule[key] = value; touch(); }, { "aria-label": label, min: key === "window_secs" ? 1 : 0 });
    const frame = rules.length === 0
      ? el("p.hint", t("No path has its own limit. Paths without one share the limits above."))
      : table(
          [
            {
              title: t("Path"),
              cell: (rule) => el(
                "div.action-control",
                select(rule.match_type, MATCH_TYPES, (value) => { rule.match_type = value; touch(); }, { "aria-label": t("Match type") }),
                input(rule.pattern, (value) => { rule.pattern = value; touch(); }, {
                  class: "input mono",
                  "aria-label": t("Path pattern"),
                  placeholder: "/login",
                }),
              ),
            },
            {
              title: t("Counted by"),
              cell: (rule) => {
                const [kind, name = ""] = (rule.key ?? "client_ip").split(/:(.*)/s);
                const named = kind === "cookie" || kind === "header";
                return el(
                  "div.action-control",
                  select(kind, RATE_KEYS, (value) => {
                    if (value === "client_ip") delete rule.key;
                    else rule.key = value === "cookie" ? "cookie:session" : value === "header" ? "header:x-api-key" : value;
                    draw();
                    touch();
                  }, { "aria-label": t("Counted by") }),
                  named ? input(name, (value) => { rule.key = `${kind}:${value.trim()}`; touch(); }, { class: "input mono", "aria-label": t("Name") }) : "",
                );
              },
            },
            { title: t("Window (s)"), cell: (rule) => number(rule, "window_secs", t("Window in seconds")) },
            { title: t("Soft limit"), cell: (rule) => number(rule, "soft_limit_requests", t("Soft limit in requests")) },
            {
              title: t("Then"),
              cell: (rule) => verdictControl(rule.soft_limit_action, (value) => { rule.soft_limit_action = value; touch(); }, rule.pattern ? t("Over the soft limit of {path}", { path: rule.pattern }) : t("Over the soft limit of this path"), { allow: SOFT }),
            },
            { title: t("Hard limit"), cell: (rule) => number(rule, "hard_limit_requests", t("Hard limit in requests")) },
            { title: t("Ban (s)"), cell: (rule) => (rule.key ? el("span.hint", { title: t("Only a limit by client IP bans; others refuse the request.") }, "—") : number(rule, "hard_limit_ban_secs", t("Ban length in seconds"))) },
            {
              title: "",
              cell: (rule) => removeButton(t("Remove this limit"), () => {
                limit.path_rules = rules.filter((other) => other !== rule);
                draw();
                touch();
              }),
            },
          ],
          rules,
        );
    frame.classList?.add("table-sticky");
    holder.replaceChildren(
      frame,
      button(t("Add path limit"), async () => {
        limit.path_rules.push({
          id: newRuleId(limit.path_rules, "rate"),
          match_type: "prefix",
          pattern: "",
          window_secs: limit.window_secs,
          soft_limit_requests: Math.max(1, Math.floor(limit.soft_limit_requests / 10)),
          soft_limit_action: "challenge",
          hard_limit_requests: Math.max(1, Math.floor(limit.hard_limit_requests / 10)),
          hard_limit_ban_secs: limit.hard_limit_ban_secs,
        });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
  };
  draw();
  return holder;
}

function scanSection(waf, touch, global) {
  waf.scan_protection ??= {};
  const own = waf.scan_protection;
  const number = (key, label, hint) => field(label, input(own[key] ?? "", (value) => {
    const parsed = Number(value);
    if (value.trim() === "" || !Number.isFinite(parsed) || parsed < 1) delete own[key];
    else own[key] = Math.round(parsed);
    touch();
  }, { type: "number", min: 1, placeholder: t("Global: {value}", { value: global[key] }) }), hint);
  const state = own.enabled === undefined ? "inherit" : own.enabled ? "on" : "off";
  return section(
    t("Path scanner protection"),
    t("Bans a client that collects too many 404 answers from this domain. Leave a field empty to use the global value from Settings."),
    field(t("Protection"), select(state, [
      ["inherit", global.enabled ? t("Use the global setting (on)") : t("Use the global setting (off)")],
      ["on", t("On for this domain")],
      ["off", t("Off for this domain")],
    ], (value) => {
      if (value === "inherit") delete own.enabled;
      else own.enabled = value === "on";
      touch();
    })),
    el(
      "div.field-grid",
      number("threshold", t("404 answers before a ban")),
      number("window_secs", t("Within this many seconds")),
      number("ban_secs", t("Ban length (seconds)")),
    ),
  );
}

// Made-up answers in place of refusals. The server generates them; nothing real is served.
function decoySection(waf, touch) {
  waf.decoys ??= {};
  const decoys = waf.decoys;
  const set = (key) => (value) => {
    if (value) decoys[key] = true;
    else delete decoys[key];
    touch();
  };
  return section(
    t("Decoys"),
    t("Instead of a refusal, answer with made-up content that wastes the time of whoever asked. The content is generated and holds nothing real; the same path always gets the same answer."),
    el(
      "div.toggle-list",
      toggle(!!decoys.bait_files, set("bait_files"), t("Bait files"),
        t("Probes for /.env, /.git, .htpasswd, wp-config.php, SQL dumps, .aws/credentials or SSH keys get a believable file full of fake passwords and keys. Bans, IP lists, rate limits and Under Attack still answer first.")),
      toggle(!!decoys.ai_labyrinth, set("ai_labyrinth"), t("AI labyrinth"),
        t("AI crawlers that a bot rule stops get endless generated pages of nonsense that link to more of the same, instead of a refusal. Needs the AI scrapers action to block or challenge, or an expression rule on the ai_crawler set.")),
    ),
    field(t("Slow down decoys"), select(String(decoys.tarpit_secs ?? 0), [
      ["0", t("Off: send at once")],
      ...[10, 30, 60, 120, 300].map((secs) => [String(secs), t("Over {n} seconds", { n: secs })]),
    ], (value) => {
      const secs = Number(value);
      if (secs > 0) decoys.tarpit_secs = secs;
      else delete decoys.tarpit_secs;
      touch();
    }), t("Each decoy trickles out a few bytes at a time, holding the client that waits for it. At most 512 are slowed at once on a node; the rest are sent whole.")),
  );
}

function crsSection(waf, touch) {
  waf.crs ??= {};
  const crs = waf.crs;
  crs.mode ??= "off";
  crs.paranoia ??= 1;
  crs.inbound_threshold ??= 5;
  crs.exclusions ??= [];
  crs.body_bytes ??= 131072;
  const set = (key) => (value) => {
    crs[key] = value;
    touch();
  };
  const exclusions = (crs.exclusions ?? []).map((exclusion) =>
    exclusion.path ? `${exclusion.rules} ${exclusion.path}` : exclusion.rules);
  return section(
    t("OWASP CRS rules"),
    t("A subset of the OWASP Core Rule Set with anomaly scoring: each matching rule adds to a score, and a request that reaches the threshold is refused."),
    el(
      "div.field-grid",
      field(t("Mode"), select(crs.mode, [
        ["off", t("Off")],
        ["log", t("Log only")],
        ["enforce", t("Enforce")],
      ], set("mode"))),
      field(t("Paranoia level"), select(String(crs.paranoia), [
        ["1", t("1: few false positives")],
        ["2", t("2: stricter")],
      ], (value) => set("paranoia")(Number(value)))),
      field(t("Score threshold"), numberInput(crs.inbound_threshold, set("inbound_threshold"), { min: 1 }), t("A critical rule scores 5, so 5 refuses on the first one.")),
      field(t("Body bytes inspected"), numberInput(crs.body_bytes, set("body_bytes"), { min: 0 })),
    ),
    field(t("Exclusions"), linesInput(exclusions, (lines) => {
      crs.exclusions = lines.map((line) => {
        const [rules, path] = line.split(/\s+/, 2);
        return path ? { rules, path } : { rules };
      });
      touch();
    }, { placeholder: "942100\n941000-941999 /editor/" }), t("One per line: a rule id or a range, then optionally a path prefix it applies under.")),
  );
}

function rateGroup(waf, touch, scan) {
  const limit = waf.rate_limit;
  const set = (key) => (value) => {
    limit[key] = value;
    touch();
  };
  return [
    groupTitle(t("Rate limiting and bans"), t("Counted per client IP. Going over the hard limit bans the address, at L3 where XDP runs.")),
    section(
      t("Requests per client"),
      t("A path with its own limit is counted apart, and the first matching path wins."),
      toggle(limit.enabled, set("enabled"), t("Limit requests per client")),
      el(
        "div.field-grid",
        field(t("Soft limit (requests)"), numberInput(limit.soft_limit_requests, set("soft_limit_requests"))),
        field(t("Counted over"), durationInput(limit.window_secs, set("window_secs"), { min: 1 })),
        field(t("Over the soft limit"), verdictControl(limit.soft_limit_action, set("soft_limit_action"), t("Over the soft limit"), { allow: SOFT })),
      ),
      el(
        "div.field-grid",
        field(t("Hard limit (requests)"), numberInput(limit.hard_limit_requests, set("hard_limit_requests"))),
        field(t("Then banned for"), durationInput(limit.hard_limit_ban_secs, set("hard_limit_ban_secs"))),
      ),
    ),
    fold(
      t("Limits per path and path scanners"),
      t("Stricter limits for single paths, and bans for clients that look for files that do not exist."),
      panel(t("Per path"), null, pathRateRules(limit, touch)),
      scanSection(waf, touch, scan),
    ),
  ];
}

function accessTab(waf, sets, touch, redraw, observed, prefill) {
  if (waf.mode === "advanced") {
    return [modeSwitch(waf, touch, redraw), groupTitle(t("Expression rules")), expressionSection(waf, touch, observed)];
  }
  return [
    accessRules(waf, sets, touch, redraw, prefill),
    fold(
      t("Countries, networks and lists"),
      t("Every list in full: several addresses at once, what other countries get, IP sets and ban lengths."),
      listsSection(waf, touch),
      ...networkGroup(waf, sets, touch),
    ),
    fold(
      t("Write rules of your own"),
      t("Advanced mode replaces the lists above and the bot rules with expressions, such as: country is not PL and path starts with /admin."),
      modeSwitch(waf, touch, redraw),
    ),
  ];
}

function botsTab(waf, sets, touch, shared) {
  return waf.mode === "advanced"
    ? [notice("info", t("Advanced mode is on"), t("Expression rules under Access rules replace these settings. Switch back to basic mode there to use them."))]
    : botsGroup(waf, sets, touch, shared);
}

export async function render(root, { domain: name, params }) {
  let sets = [];
  let shared = { ja4_tool_fingerprints: [], scan_protection: { enabled: true, threshold: 50, window_secs: 60, ban_secs: 3600 }, adaptive: { mode: "observe", protect_backend: true, client_backend_secs: 30, behaviour_score: 100 } };
  try {
    let agents;
    [sets, shared, agents] = await Promise.all([api.ipSets(), api.settings(), api.agents().catch(() => null)]);
    shared.loaded = true;
    const categories = agents?.categories ?? [];
    agentCategories = categories.filter((category) => !category.own_field).map((category) => category.name);
    useAgentCategories(categories.map((category) => category.name));
  } catch (err) {
    root.append(notice("bad", t("IP sets could not be loaded"), err.message));
  }
  // An address handed over by the search fills the form once.
  let pending = params?.[1] ?? "";
  return domainEditor(root, name, {
    scopes: ["waf"],
    view: "waf",
    title: t("Security rules"),
    intro: t("Pick a security level, then fine-tune it on the tabs. Rules are checked in tab order, and the first one that stops a request decides."),
    saved: t("Rules saved"),
    tab: params?.[0],
    build: (view, touch, context) => [
      view.domain.waf.paused
        ? notice("warn", t("Protection is paused"), t("None of these rules apply until it is resumed under Settings."))
        : null,
      securityLevel(view.domain, touch, context),
    ],
    tabs: [
      {
        key: "access",
        label: t("Access rules"),
        hint: t("Who gets in by address alone: allow and block lists, countries, networks and IP sets."),
        build: (view, touch, context) => {
          const prefill = pending;
          pending = "";
          return accessTab(view.domain.waf, sets, touch, context.redraw, view.observed, prefill);
        },
      },
      {
        key: "bots",
        label: t("Bots"),
        hint: t("Recognized from the User-Agent and the TLS fingerprint."),
        build: (view, touch) => botsTab(view.domain.waf, sets, touch, shared),
      },
      {
        key: "attacks",
        label: t("Attack protection"),
        hint: t("Looks inside requests for injections, file probes and known attack patterns."),
        build: (view, touch, context) => [
          ...inspectionGroup(view, touch),
          domainPentest(view, touch, context.redraw, shared.pentest_guard),
          fold(
            t("More attack protection"),
            t("Decoys that waste an attacker's time, and the OWASP rule set."),
            decoySection(view.domain.waf, touch),
            crsSection(view.domain.waf, touch),
          ),
        ],
      },
      {
        key: "rate",
        label: t("Rate limiting"),
        hint: t("How many requests one client may send before it is challenged or banned."),
        build: (view, touch, context) => {
          const [title, limits, more] = rateGroup(view.domain.waf, touch, shared.scan_protection);
          return [title, limits, domainAdaptive(view, touch, context.redraw, shared.adaptive), loginSection(view, touch, context.redraw), more];
        },
      },
    ],
  });
}
