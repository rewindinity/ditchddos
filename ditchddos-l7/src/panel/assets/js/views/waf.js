import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { count } from "../format.js";
import {
  actionControl,
  button,
  editor,
  empty,
  field,
  header,
  input,
  ja4Stack,
  linesInput,
  notice,
  numberInput,
  section,
  segmented,
  select,
  table,
  textarea,
  toast,
  toggle,
} from "../ui.js";
import { addDomainLink, domainPicker } from "./picker.js";

const SOFT_ACTIONS = [["challenge", "Challenge"], ["drop", "Block"]];
const MATCH_TYPES = [["exact", "Exact"], ["prefix", "Prefix"], ["regex", "Regex"]];
const ERROR_STATUSES = [403, 429, 502];

function listsSection(waf, touch) {
  const set = (key) => (values) => {
    waf[key] = values;
    touch();
  };
  return section(
    "Allow and block lists",
    "One IP or subnet per line. An allowed address skips every rule below.",
    el(
      "div.field-grid",
      field("Always allow", linesInput(waf.ip_whitelist, set("ip_whitelist"), { class: "input mono", rows: 5 })),
      field("Always block", linesInput(waf.ip_blacklist, set("ip_blacklist"), { class: "input mono", rows: 5 })),
    ),
  );
}

// Edits a name-to-action map, offering only names not used yet.
function ruleMap(rules, names, touch, { addLabel, rowLabel, banDefault }) {
  const holder = el("div.rule-rows");
  const draw = () => {
    clear(holder);
    for (const name of Object.keys(rules).sort()) {
      holder.append(
        el(
          "div.rule-row",
          el("span.rule-name.mono", name),
          actionControl(rules[name], (value) => {
            rules[name] = value;
            touch();
          }, `${rowLabel} ${name}`, { defaultBanSecs: banDefault }),
          button("", async () => {
            delete rules[name];
            draw();
            touch();
          }, { name: "bx-x", title: `Remove ${name}`, kind: "quiet" }),
        ),
      );
    }

    const unused = names.filter((name) => !(name in rules));
    if (unused.length > 0) {
      const picker = select("", [["", addLabel], ...unused.map((name) => [name, name])], (value) => {
        if (!value) return;
        rules[value] = "drop";
        draw();
        touch();
      }, { "aria-label": addLabel });
      holder.append(picker);
    } else if (names.length === 0) {
      holder.append(el("p.hint", "Add .cidr files under IP sets first."));
    }
  };
  draw();
  return holder;
}

function geoSection(waf, sets, touch) {
  const countries = sets.filter((set) => set.category === "geoip").map((set) => set.name);
  return section(
    "Countries",
    "Decided from the GeoIP sets. Visitors from anywhere else get the default.",
    ruleMap(waf.geoip_rules, countries, touch, {
      addLabel: "Add a country",
      rowLabel: "Action for",
      banDefault: waf.full_drop_ban_secs,
    }),
    field("Everyone else", actionControl(waf.geoip_default_action, (value) => {
      waf.geoip_default_action = value;
      touch();
    }, "Action for other countries", { defaultBanSecs: waf.full_drop_ban_secs })),
  );
}

function maliciousSection(waf, sets, touch) {
  const lists = sets.filter((set) => set.category === "malicious").map((set) => set.name);
  return section(
    "Malicious networks",
    "Sets without their own rule use the default.",
    ruleMap(waf.malicious_rules, lists, touch, {
      addLabel: "Add a list",
      rowLabel: "Action for",
      banDefault: waf.full_drop_ban_secs,
    }),
    field("Default for listed networks", actionControl(waf.malicious_ipset_action, (value) => {
      waf.malicious_ipset_action = value;
      touch();
    }, "Default action for malicious networks", { defaultBanSecs: waf.full_drop_ban_secs })),
    field("Default ban length (seconds)", numberInput(waf.full_drop_ban_secs, (value) => {
      waf.full_drop_ban_secs = value;
      touch();
    }), "Used by any Block and ban rule without its own length."),
  );
}

function asnSection(waf, sets, touch) {
  waf.asn_rules ??= {};
  const asns = sets
    .filter((set) => set.category === "asn")
    .map((set) => (set.name.startsWith("group-") ? `group:${set.name.slice(6)}` : set.name));
  return section(
    "Networks by AS",
    "Decided from the ASN sets and groups under IP Sets & Feeds.",
    ruleMap(waf.asn_rules, asns, touch, {
      addLabel: "Add an AS or group",
      rowLabel: "Action for",
      banDefault: waf.full_drop_ban_secs,
    }),
  );
}

function botsSection(waf, touch) {
  const bot = waf.anti_bot;
  const rows = [
    ["crawlers_action", "Crawlers", "Search engine bots"],
    ["scanners_action", "Scanners", "sqlmap, nuclei, nikto"],
    ["seo_action", "SEO tools", "AhrefsBot, SemrushBot"],
    ["ai_scrapers_action", "AI scrapers", "GPTBot, ClaudeBot, Bytespider"],
    ["cli_tools_action", "Command-line tools", "curl, wget, python-requests"],
    ["ja4_mismatch_action", "JA4 mismatch", "Claims to be a browser, but its TLS says otherwise"],
  ];
  return section(
    "Bots",
    "Recognized from the User-Agent and the TLS fingerprint.",
    el(
      "div.rule-rows",
      rows.map(([key, label, hint]) =>
        el(
          "div.rule-row",
          el("span.rule-name", el("span", label), el("span.hint", hint)),
          actionControl(bot[key], (value) => {
            bot[key] = value;
            touch();
          }, `Action for ${label}`, { defaultBanSecs: waf.full_drop_ban_secs }),
        ),
      ),
    ),
  );
}

function newRuleId(rules, prefix) {
  const used = new Set(rules.map((rule) => rule.id));
  for (let index = 1; ; index += 1) {
    const id = `${prefix}-${index}`;
    if (!used.has(id)) return id;
  }
}

function pathsSection(waf, touch) {
  const filter = waf.path_filter;
  const holder = el("div");

  const draw = () => {
    clear(holder);
    if (filter.custom_rules.length > 0) {
      holder.append(
        table(
          [
            {
              title: "Path",
              cell: (rule) => input(rule.pattern, (value) => { rule.pattern = value; touch(); }, {
                class: "input mono",
                "aria-label": "Path pattern",
                placeholder: "/admin/*",
              }),
            },
            {
              title: "Match",
              cell: (rule) => select(rule.match_type, MATCH_TYPES, (value) => { rule.match_type = value; touch(); }, { "aria-label": "Match type" }),
            },
            {
              title: "Allowed from",
              cell: (rule) => input(rule.allowed_sources.join(", "), (value) => {
                rule.allowed_sources = value.split(",").map((entry) => entry.trim()).filter(Boolean);
                touch();
              }, { placeholder: "PL.cidr, 192.0.2.0/24", "aria-label": "Allowed sources" }),
            },
            {
              title: "Everyone else",
              cell: (rule) => actionControl(rule.action, (value) => { rule.action = value; touch(); }, "Action for other sources", { defaultBanSecs: waf.full_drop_ban_secs }),
            },
            {
              title: "",
              cell: (rule) => button("", async () => {
                filter.custom_rules = filter.custom_rules.filter((other) => other !== rule);
                draw();
                touch();
              }, { name: "bx-x", title: "Remove this rule", kind: "quiet" }),
            },
          ],
          filter.custom_rules,
        ),
      );
    }
    holder.append(
      button("Add path rule", async () => {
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

  return section(
    "URL paths",
    "Built-in protection catches path traversal and files such as /.env and /.git.",
    toggle(filter.builtin_security_filters, (value) => {
      filter.builtin_security_filters = value;
      touch();
    }, "Block dangerous paths"),
    field("When one is requested", actionControl(filter.builtin_action, (value) => {
      filter.builtin_action = value;
      touch();
    }, "Action for dangerous paths", { defaultBanSecs: waf.full_drop_ban_secs })),
    holder,
  );
}

function lfiSection(view, touch) {
  const { waf } = view.domain;
  const lfi = waf.path_filter.lfi;
  const counts = view.lfi_counts ?? {};
  const set = (key) => (value) => {
    lfi[key] = value;
    touch();
  };
  const counterSummary = el(
    "p.hint",
    `Matches since start: ${count(counts["lfi-traversal"] ?? 0)} traversal · ${count(counts["lfi-target"] ?? 0)} target file · ${count(counts["lfi-wrapper"] ?? 0)} stream wrapper · ${count(counts["lfi-nul"] ?? 0)} NUL byte`,
  );
  return section(
    "File inclusion (LFI)",
    "Looks for paths to system files, traversal, stream wrappers such as php:// and NUL bytes in the path and in parameters, through every encoding a backend might decode.",
    counterSummary,
    toggle(lfi.enabled, set("enabled"), "Block file inclusion attempts"),
    field("When one is found", actionControl(lfi.action, set("action"), "Action for file inclusion attempts", { defaultBanSecs: waf.full_drop_ban_secs })),
    toggle(lfi.inspect_query, set("inspect_query"), "Inspect query parameters"),
    toggle(lfi.inspect_cookies, set("inspect_cookies"), "Inspect cookies", "Off by default: some sites keep paths in cookies."),
    field(
      "Inspect form bodies up to (bytes)",
      numberInput(lfi.inspect_form_body_bytes, set("inspect_form_body_bytes"), { max: 1048576, step: 1024 }),
      "0 leaves bodies alone. Above 0, that much of each form body is held back and checked before it reaches the backend.",
    ),
    field(
      "Extra files to protect",
      linesInput(lfi.extra_targets, set("extra_targets"), { placeholder: "/srv/app/config/secrets.yml", class: "input mono" }),
      "One path per line, absolute or relative to a root. They join the built-in list of system files.",
    ),
  );
}

function softAction(rule, onChange, label) {
  return actionControl(rule, onChange, label, { actions: SOFT_ACTIONS });
}

function pathRateRules(limit, touch) {
  const holder = el("div");
  const draw = () => {
    const rules = limit.path_rules;
    const number = (rule, key, label) =>
      numberInput(rule[key], (value) => { rule[key] = value; touch(); }, { "aria-label": label, min: key === "window_secs" ? 1 : 0 });
    holder.replaceChildren(
      rules.length === 0
        ? el("p.hint", "No path has its own limit. Paths without one share the limits above.")
        : table(
            [
              {
                title: "Path",
                cell: (rule) => el(
                  "div.action-control",
                  select(rule.match_type, MATCH_TYPES, (value) => { rule.match_type = value; touch(); }, { "aria-label": "Match type" }),
                  input(rule.pattern, (value) => { rule.pattern = value; touch(); }, {
                    class: "input mono",
                    "aria-label": "Path pattern",
                    placeholder: "/login",
                  }),
                ),
              },
              { title: "Window (s)", cell: (rule) => number(rule, "window_secs", "Window in seconds") },
              { title: "Soft", cell: (rule) => number(rule, "soft_limit_requests", "Soft limit in requests") },
              {
                title: "Then",
                cell: (rule) => softAction(rule.soft_limit_action, (value) => { rule.soft_limit_action = value; touch(); }, `Over the soft limit of ${rule.pattern || "this path"}`),
              },
              { title: "Hard", cell: (rule) => number(rule, "hard_limit_requests", "Hard limit in requests") },
              { title: "Ban (s)", cell: (rule) => number(rule, "hard_limit_ban_secs", "Ban length in seconds") },
              {
                title: "",
                cell: (rule) => button("", async () => {
                  limit.path_rules = rules.filter((other) => other !== rule);
                  draw();
                  touch();
                }, { name: "bx-x", title: "Remove this limit", kind: "quiet" }),
              },
            ],
            rules,
          ),
      button("Add path limit", async () => {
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

function rateSection(waf, touch) {
  const limit = waf.rate_limit;
  const set = (key) => (value) => {
    limit[key] = value;
    touch();
  };
  return section(
    "Rate limit",
    "Counted per client IP. Going over the hard limit bans the address at L3. A path with its own limit is counted apart, and the first match wins.",
    toggle(limit.enabled, set("enabled"), "Limit requests per client"),
    el(
      "div.field-grid",
      field("Window (seconds)", numberInput(limit.window_secs, set("window_secs"), { min: 1 })),
      field("Soft limit (requests)", numberInput(limit.soft_limit_requests, set("soft_limit_requests"))),
      field("Over the soft limit", softAction(limit.soft_limit_action, set("soft_limit_action"), "Over the soft limit")),
      field("Hard limit (requests)", numberInput(limit.hard_limit_requests, set("hard_limit_requests"))),
      field("Ban length (seconds)", numberInput(limit.hard_limit_ban_secs, set("hard_limit_ban_secs"))),
    ),
    el("h3.subhead", "Per path"),
    pathRateRules(limit, touch),
  );
}

// Lists JA4 entries with the TLS stack that is actually compared.
function ja4List(entries, onChange, { rows = 4, label }) {
  const stacks = el("ul.ja4-stacks");
  const drawStacks = (values) => {
    stacks.replaceChildren(
      ...values.map((entry) => el("li", el("span.mono", ja4Stack(entry)), entry !== ja4Stack(entry) && el("span.hint", ` from ${entry}`))),
    );
  };
  drawStacks(entries);
  return el(
    "div.ja4-list",
    field(label, linesInput(entries, (values) => {
      drawStacks(values);
      onChange(values);
    }, { class: "input mono", rows, spellcheck: "false" }), "A full JA4 or just its b_c part, one per line. Only the TLS stack (b_c) is compared."),
    stacks,
  );
}

function ja4Section(waf, touch, shared) {
  const draft = { fingerprints: [...shared.ja4_tool_fingerprints] };
  return section(
    "JA4 tool fingerprints",
    "A client claiming to be a browser while its TLS handshake matches one of these is a JA4 mismatch. Built-in tools are always included.",
    ja4List(waf.anti_bot.ja4_tool_fingerprints, (values) => {
      waf.anti_bot.ja4_tool_fingerprints = values;
      touch();
    }, { label: "For this domain" }),
    ja4List(draft.fingerprints, (values) => { draft.fingerprints = values; }, { label: "For every domain" }),
    button("Save the list for every domain", async () => {
      const saved = await api.updateJa4(draft.fingerprints);
      shared.ja4_tool_fingerprints = saved.ja4_tool_fingerprints;
      toast("Saved the JA4 list for every domain");
    }, { name: "bx-save" }),
  );
}

function templateName(domainName, status) {
  const folder = domainName.replace("*.", "wildcard.");
  return `${folder}/${status}.html`;
}

function errorPagesSection(view, touch, pendingTemplates) {
  const { domain } = view;
  const holder = el("div");

  async function drawCustom() {
    clear(holder);
    holder.append(
      el("p.hint", "Placeholders: {{status}}, {{reason}}, {{description}}, {{ray_id}}, {{client_ip}}."),
    );
    for (const status of ERROR_STATUSES) {
      const name = domain.error_pages.templates?.[status];
      let html = "";
      try {
        html = (await api.template(name ?? `${status}.html`)).html;
      } catch {
        html = "";
      }
      holder.append(
        field(`${status} page`, textarea(html, (value) => {
          const target = templateName(domain.domain, status);
          domain.error_pages.templates[status] = target;
          pendingTemplates.set(target, value);
          touch();
        }, { class: "input mono", rows: 6 })),
      );
    }
  }

  const draw = () => {
    clear(holder);
    if (domain.error_pages.mode === "default_template") {
      holder.append(
        toggle(domain.error_pages.show_client_ip ?? false, (value) => {
          domain.error_pages.show_client_ip = value;
          touch();
        }, "Show visitors their IP address"),
      );
    } else if (domain.error_pages.mode === "custom_html") {
      drawCustom();
    } else {
      holder.append(el("p.hint", "Sends only the status code, which saves the most bandwidth during an attack."));
    }
  };

  const modes = {
    empty_body: () => ({ mode: "empty_body" }),
    default_template: () => ({ mode: "default_template", show_client_ip: false }),
    custom_html: () => ({ mode: "custom_html", templates: {} }),
  };

  draw();
  return section(
    "Error pages",
    "What a rejected visitor sees.",
    segmented(domain.error_pages.mode, [
      ["empty_body", "Empty response"],
      ["default_template", "Default page"],
      ["custom_html", "Custom HTML"],
    ], (value) => {
      domain.error_pages = modes[value]();
      draw();
      touch();
    }, "Error page format"),
    holder,
  );
}

export async function render(root, [name]) {
  let domains;
  let sets;
  let shared;
  try {
    [domains, sets, shared] = await Promise.all([api.domains(), api.ipSets(), api.settings()]);
  } catch (err) {
    root.append(notice("bad", "Rules could not be loaded", err.message));
    return null;
  }
  if (domains.length === 0) {
    root.append(header("WAF rules"), empty("No domains yet", "Add a domain to write rules for it.", addDomainLink()));
    return null;
  }

  let view = domains.find(({ domain }) => domain.domain === name) ?? domains[0];
  const current = view.domain.domain;
  const pendingTemplates = new Map();
  const body = el("div");

  const form = editor(async () => {
    for (const [template, html] of pendingTemplates) {
      await api.saveTemplate(template, html);
    }
    pendingTemplates.clear();
    view = await api.updateDomain(current, view.domain, view.revision);
    toast("Rules saved");
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });

  const draw = () => {
    const { waf } = view.domain;
    clear(body).append(
      listsSection(waf, form.touch),
      geoSection(waf, sets, form.touch),
      asnSection(waf, sets, form.touch),
      maliciousSection(waf, sets, form.touch),
      botsSection(waf, form.touch),
      ja4Section(waf, form.touch, shared),
      pathsSection(waf, form.touch),
      lfiSection(view, form.touch),
      rateSection(waf, form.touch),
      errorPagesSection(view, form.touch, pendingTemplates),
    );
  };
  form.onDiscard(async () => {
    const fresh = await api.domains();
    view = fresh.find(({ domain }) => domain.domain === current);
    pendingTemplates.clear();
    form.clean();
    draw();
  });
  draw();

  root.append(
    header("WAF rules", "Checked in this order, top to bottom.", domainPicker(domains, current, "waf")),
    body,
    form.bar,
  );
  return () => form.clean();
}

