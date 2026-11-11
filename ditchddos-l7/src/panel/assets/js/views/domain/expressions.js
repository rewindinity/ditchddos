import { clear, el, icon } from "../../dom.js";
import { button, empty, field, input, notice, section, segmented, select, toggle } from "../../ui.js";

const FIELDS = [
  ["client_ip", "Client IP"],
  ["ip_set", "IP set"],
  ["asn", "ASN"],
  ["country", "Country"],
  ["source", "Source"],
  ["user_agent", "User-Agent"],
  ["uri_path", "URI path"],
  ["suspect", "Suspect request"],
];
const MEMBERSHIP = [["eq", "is"], ["ne", "is not"], ["in", "is one of"], ["not_in", "is not one of"]];
const TEXT_OPS = [...MEMBERSHIP, ["contains", "contains"], ["starts_with", "starts with"], ["ends_with", "ends with"], ["matches", "matches regex"]];
const SOURCES = [
  ["bad_network", "Bad network"],
  ["uptime_monitor", "Uptime monitor"],
  ["verified_bot", "Verified search bot"],
  ["known_bot", "Any known bot"],
  ["seo_bot", "SEO bot"],
  ["search_crawler", "Search crawler"],
  ["ai_scraper", "AI scraper"],
  ["scanner", "Vulnerability scanner"],
  ["cli_tool", "Command line tool"],
];
const SUSPECTS = [
  ["any", "Any of the below"],
  ["suspect_path", "Suspect path"],
  ["lfi", "LFI"],
  ["sqli", "SQL injection"],
  ["xss", "XSS"],
];
const ACTIONS = [
  ["pass", "Pass"],
  ["block", "Block"],
  ["challenge", "Challenge"],
  ["strict", "Pass with fallback Block (strict exclusive rule)"],
];
const ELSE = [["", "Next rule decides"], ["pass", "Pass"], ["block", "Block"], ["challenge", "Challenge"]];
const LABEL = (list, key) => list.find(([value]) => value === key)?.[1] ?? key;
const placeholders = {
  client_ip: "203.0.113.10 or 198.51.100.0/24",
  ip_set: "office-vpn",
  asn: "AS47830",
  country: "PL",
  user_agent: "curl/",
  uri_path: "/admin",
};

const opsFor = (fieldName) => (fieldName === "user_agent" || fieldName === "uri_path" ? TEXT_OPS : MEMBERSHIP);
const isList = (op) => op === "in" || op === "not_in";

function flat(when) {
  if (when.type === "match") return { join: "all", items: [when] };
  if ((when.type === "all" || when.type === "any") && when.of.every((item) => item.type === "match")) {
    return { join: when.type, items: when.of };
  }
  return null;
}

function assemble(join, items) {
  return items.length === 1 ? items[0] : { type: join, of: items };
}

const newMatch = () => ({ type: "match", field: "country", op: "ne", value: "" });

function valueText(item) {
  return isList(item.op) ? (item.values ?? []).join(", ") : item.value;
}

function describeMatch(item) {
  const fieldLabel = LABEL(FIELDS, item.field);
  const op = LABEL(opsFor(item.field), item.op);
  const shown = (raw) => (item.field === "source" ? LABEL(SOURCES, raw) : item.field === "suspect" ? LABEL(SUSPECTS, raw) : raw);
  const value = isList(item.op)
    ? `[${(item.values ?? []).map(shown).join(", ")}]`
    : `"${shown(item.value)}"`;
  return `${fieldLabel} ${op} ${value}`;
}

export function describe(when) {
  switch (when.type) {
    case "match":
      return describeMatch(when);
    case "not":
      return `NOT (${describe(when.of)})`;
    default:
      return when.of.map((part) => (part.type === "match" ? describe(part) : `(${describe(part)})`)).join(when.type === "all" ? " AND " : " OR ");
  }
}

export function expression(rule) {
  const action = (value) => LABEL(ACTIONS, value).split(" ")[0];
  return `IF ${describe(rule.when)} THEN ${action(rule.then)}${rule.else ? ` ELSE ${action(rule.else)}` : ""}`;
}

function conditionRow(item, onChange, onRemove, removable) {
  const holder = el("div.expression-value");
  const drawValue = () => {
    clear(holder);
    if ((item.field === "source" || item.field === "suspect") && !isList(item.op)) {
      const options = item.field === "source" ? SOURCES : SUSPECTS;
      if (!options.some(([value]) => value === item.value)) item.value = options[0][0];
      holder.append(select(item.value, options, (value) => {
        item.value = value;
        onChange();
      }, { "aria-label": "Value" }));
      return;
    }
    const hint = item.field === "source" ? SOURCES.map(([value]) => value).join(", ") : item.field === "suspect" ? SUSPECTS.map(([value]) => value).join(", ") : placeholders[item.field];
    holder.append(input(valueText(item), (value) => {
      if (isList(item.op)) item.values = value.split(",").map((part) => part.trim()).filter(Boolean);
      else item.value = value.trim();
      onChange();
    }, { class: "input mono", placeholder: isList(item.op) ? `a, b${hint ? ` (${hint})` : ""}` : hint, "aria-label": "Value" }));
  };
  const opWrap = el("div.expression-op");
  const drawOps = () => {
    clear(opWrap).append(select(item.op, opsFor(item.field), (value) => {
      const wasList = isList(item.op);
      item.op = value;
      if (isList(value) && !wasList) {
        item.values = item.value ? [item.value] : [];
        item.value = "";
      } else if (!isList(value) && wasList) {
        item.value = (item.values ?? [])[0] ?? "";
        delete item.values;
      }
      drawValue();
      onChange();
    }, { "aria-label": "Operator" }));
  };
  drawValue();
  drawOps();
  return el(
    "div.expression-row",
    select(item.field, FIELDS, (value) => {
      item.field = value;
      if (!opsFor(value).some(([op]) => op === item.op)) item.op = "eq";
      item.value = "";
      delete item.values;
      drawOps();
      drawValue();
      onChange();
    }, { "aria-label": "Field" }),
    opWrap,
    holder,
    removable ? button("", onRemove, { name: "bx-x", title: "Remove condition", kind: "quiet" }) : "",
  );

}

function ruleCard(rules, index, touch, redraw) {
  const rule = rules[index];
  const preview = el("code.expression-preview");
  const showPreview = () => { preview.textContent = expression(rule); };
  const changed = () => {
    showPreview();
    touch();
  };
  const parts = flat(rule.when);
  const conditions = el("div.expression-conditions");

  const drawConditions = () => {
    clear(conditions);
    if (!parts) {
      conditions.append(notice("info", "A nested condition", "Edit it in config.json. You can still reorder, switch off or delete the rule."));
      return;
    }
    const sync = () => {
      rule.when = assemble(parts.join, parts.items);
      changed();
    };
    parts.items.forEach((item, position) => {
      if (position > 0) {
        conditions.append(el("div.expression-join", segmented(parts.join, [["all", "AND"], ["any", "OR"]], (value) => {
          parts.join = value;
          sync();
          drawConditions();
        }, "Join conditions")));
      }
      conditions.append(conditionRow(item, sync, () => {
        parts.items.splice(position, 1);
        sync();
        drawConditions();
      }, parts.items.length > 1));
    });
    conditions.append(button("Add condition", async () => {
      parts.items.push(newMatch());
      sync();
      drawConditions();
    }, { name: "bx-plus", kind: "quiet" }));
  };
  drawConditions();
  showPreview();

  const strict = rule.then === "pass" && rule.else === "block";
  const move = (by) => async () => {
    const target = index + by;
    if (target < 0 || target >= rules.length) return;
    [rules[index], rules[target]] = [rules[target], rules[index]];
    touch();
    redraw();
  };

  return el(
    "div.expression-rule",
    el(
      "div.expression-head",
      el("span.expression-order", `${index + 1}`),
      input(rule.name, (value) => { rule.name = value; touch(); }, { "aria-label": "Rule name", placeholder: "Rule name" }),
      toggle(rule.enabled, (value) => { rule.enabled = value; touch(); }, "On", null, { hideLabel: false }),
      button("", move(-1), { name: "bx-chevron-up", title: "Move up", kind: "quiet" }),
      button("", move(1), { name: "bx-chevron-down", title: "Move down", kind: "quiet" }),
      button("", async () => {
        rules.splice(index, 1);
        touch();
        redraw();
      }, { name: "bx-trash", title: "Delete rule", kind: "quiet" }),
    ),
    conditions,
    el(
      "div.field-grid",
      field("Then", select(strict ? "strict" : rule.then, ACTIONS, (value) => {
        if (value === "strict") {
          rule.then = "pass";
          rule.else = "block";
        } else {
          if (strict) delete rule.else;
          rule.then = value;
        }
        changed();
        redraw();
      })),
      field("Otherwise", select(rule.else ?? "", ELSE, (value) => {
        if (value) rule.else = value;
        else delete rule.else;
        changed();
        redraw();
      }), "When the condition does not hold."),
    ),
    el("div.expression-line", icon("bx-code-alt"), preview),
  );
}

export function modeSwitch(waf, touch, redraw) {
  return el(
    "div.expression-mode",
    segmented(waf.mode ?? "basic", [
      ["basic", "Basic · Konfiguracja podstawowa"],
      ["advanced", "Advanced · Konfiguracja zaawansowana"],
    ], (value) => {
      waf.mode = value;
      if (value === "advanced") waf.expression_rules ??= [];
      touch();
      redraw();
    }, "WAF configuration mode"),
  );
}

export function expressionSection(waf, touch) {
  waf.expression_rules ??= [];
  const rules = waf.expression_rules;
  const list = el("div.expression-list");
  const draw = () => {
    clear(list);
    if (rules.length === 0) {
      list.append(empty("No rules yet", "Add a rule, such as one that lets your office IP and uptime monitors through before anything else."));
    }
    rules.forEach((_, index) => list.append(ruleCard(rules, index, touch, draw)));
  };
  draw();
  return section(
    "Rules",
    "Checked from the top. The first rule whose result stops the request decides: Pass skips every later rule and the other checks, Block refuses, Challenge asks for proof unless the client already passed one. In this mode they replace the allow lists, network, country and bot rules; request inspection and rate limits below still apply.",
    list,
    button("Add rule", async () => {
      let name = `rule ${rules.length + 1}`;
      while (rules.some((rule) => rule.name === name)) name += "'";
      rules.push({ name, enabled: true, when: newMatch(), then: "block" });
      touch();
      draw();
    }, { kind: "primary", name: "bx-plus" }),
  );
}
