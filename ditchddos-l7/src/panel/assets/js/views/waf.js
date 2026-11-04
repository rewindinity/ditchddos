import { api } from "../api.js";
import { clear, el } from "../dom.js";
import {
  actionControl,
  actionOf,
  button,
  editor,
  empty,
  field,
  header,
  input,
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

function rateSection(waf, touch) {
  const limit = waf.rate_limit;
  const set = (key) => (value) => {
    limit[key] = value;
    touch();
  };
  return section(
    "Rate limit",
    "Counted per client IP. Going over the hard limit bans the address at L3.",
    toggle(limit.enabled, set("enabled"), "Limit requests per client"),
    el(
      "div.field-grid",
      field("Window (seconds)", numberInput(limit.window_secs, set("window_secs"), { min: 1 })),
      field("Soft limit (requests)", numberInput(limit.soft_limit_requests, set("soft_limit_requests"))),
      field("Over the soft limit", select(actionOf(limit.soft_limit_action).action, SOFT_ACTIONS, (value) => {
        const named = actionOf(limit.soft_limit_action).challenge;
        set("soft_limit_action")(value === "challenge" && named ? { action: value, challenge: named } : value);
      })),
      field("Hard limit (requests)", numberInput(limit.hard_limit_requests, set("hard_limit_requests"))),
      field("Ban length (seconds)", numberInput(limit.hard_limit_ban_secs, set("hard_limit_ban_secs"))),
    ),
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
  try {
    [domains, sets] = await Promise.all([api.domains(), api.ipSets()]);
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
      maliciousSection(waf, sets, form.touch),
      botsSection(waf, form.touch),
      pathsSection(waf, form.touch),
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

