import { api } from "../api.js";
import { clear, el } from "../dom.js";
import {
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
  toast,
  toggle,
} from "../ui.js";
import { addDomainLink, domainPicker } from "./picker.js";

const MATCH_TYPES = [["exact", "Exact"], ["prefix", "Prefix"], ["regex", "Regex"]];
const OPS = [["set", "Set"], ["append", "Append"], ["set_if_absent", "Set if absent"], ["remove", "Remove"]];
const TRISTATE = [["", "Inherit"], ["true", "Yes"], ["false", "No"]];
const ERROR_AT = /^(headers\.request|headers\.response|cors\.paths)\[(\d+)\]/;
const CHECK_DELAY_MS = 400;
const OUTCOMES = {
  backend: "CORS is off here, so the backend answers the preflight.",
  same_origin: "That is this site's own origin, so it is not a cross-origin request.",
  allowed: "Allowed. The edge answers the preflight itself.",
  refused: "Refused. The edge answers without CORS headers, so the browser blocks the request.",
  forbidden: "Forbidden. The edge answers 403 and the request never reaches the backend.",
};

const commaList = (values) => (values ?? []).join(", ");
const parseList = (text) => text.split(",").map((part) => part.trim()).filter(Boolean);

// Errors by list and index, so each rule shows its own.
function groupErrors(errors) {
  const byRule = new Map();
  const general = [];
  for (const message of errors) {
    const match = ERROR_AT.exec(message);
    if (!match) {
      general.push(message);
      continue;
    }
    const key = `${match[1]}[${match[2]}]`;
    byRule.set(key, [...(byRule.get(key) ?? []), message.replace(/^[^:]+:\s*/, "")]);
  }
  return { byRule, general };
}

function corsPathRules(cors, touch, errors) {
  const holder = el("div");
  const draw = () => {
    const optionalList = (rule, key) =>
      input(rule[key] ? commaList(rule[key]) : "", (value) => {
        if (value.trim() === "") delete rule[key];
        else rule[key] = parseList(value);
        touch();
      }, { placeholder: "Inherit", "aria-label": key });
    holder.replaceChildren(
      cors.paths.length === 0
        ? el("p.hint", "Every path uses the settings above.")
        : table(
            [
              {
                title: "Path",
                cell: (rule) => el(
                  "div",
                  el(
                    "div.action-control",
                    select(rule.match_type, MATCH_TYPES, (value) => { rule.match_type = value; touch(); }, { "aria-label": "Match type" }),
                    input(rule.pattern, (value) => { rule.pattern = value; touch(); }, { class: "input mono", "aria-label": "Path pattern", placeholder: "/api/" }),
                  ),
                  errors.render(`cors.paths[${rule[INDEX]}]`),
                ),
              },
              { title: "Origins", cell: (rule) => optionalList(rule, "allowed_origins") },
              { title: "Methods", cell: (rule) => optionalList(rule, "allowed_methods") },
              { title: "Headers", cell: (rule) => optionalList(rule, "allowed_headers") },
              {
                title: "Credentials",
                cell: (rule) => select(rule.allow_credentials === undefined ? "" : String(rule.allow_credentials), TRISTATE, (value) => {
                  if (value === "") delete rule.allow_credentials;
                  else rule.allow_credentials = value === "true";
                  touch();
                }, { "aria-label": "Credentials" }),
              },
              {
                title: "",
                cell: (rule) => button("", async () => {
                  cors.paths = cors.paths.filter((other) => other !== rule);
                  draw();
                  touch();
                }, { name: "bx-x", title: "Remove this override", kind: "quiet" }),
              },
            ],
            cors.paths.map((rule, index) => Object.assign(rule, { [INDEX]: index })),
          ),
      button("Add path override", async () => {
        cors.paths.push({ match_type: "prefix", pattern: "" });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
  };
  draw();
  return holder;
}

const INDEX = Symbol("index");

function corsSection(cors, touch, errors, preview) {
  const fields = el("div.limit-fields", { hidden: cors.mode !== "edge" });
  const set = (key) => (value) => {
    cors[key] = value;
    touch();
  };
  fields.append(
    field("Allowed origins", linesInput(cors.allowed_origins, set("allowed_origins"), { class: "input mono", rows: 3, placeholder: "https://app.example.com" }), "One per line. https://*.example.com covers one subdomain level; * cannot go with credentials."),
    el(
      "div.field-grid",
      field("Methods", input(commaList(cors.allowed_methods), (value) => set("allowed_methods")(parseList(value)))),
      field("Request headers", input(commaList(cors.allowed_headers), (value) => set("allowed_headers")(parseList(value)), { placeholder: "Content-Type, Authorization" })),
      field("Exposed headers", input(commaList(cors.expose_headers), (value) => set("expose_headers")(parseList(value)))),
      field("Cache preflights for (seconds)", numberInput(cors.max_age_secs, set("max_age_secs"))),
      field("Other origins", select(cors.rejected_origin, [["omit_headers", "Answer without CORS headers"], ["forbid", "Refuse with 403"]], set("rejected_origin"))),
    ),
    toggle(cors.allow_credentials, set("allow_credentials"), "Allow cookies and credentials"),
    toggle(cors.allow_private_network, set("allow_private_network"), "Allow private network access", "Answers the Private Network Access preflight of a public page calling this site."),
    toggle(cors.cors_on_errors, set("cors_on_errors"), "Add CORS headers to DitchDDoS's own errors", "So a script reads a 403 or 429 instead of an opaque network error."),
    el("h3.subhead", "Path overrides"),
    el("p.hint", "The first matching path replaces only the fields it sets."),
    corsPathRules(cors, touch, errors),
    preview,
  );
  return section(
    "CORS",
    "With the edge mode, DitchDDoS answers preflights and writes every Access-Control header itself, before the WAF and the backend.",
    segmented(cors.mode, [["off", "Leave to the backend"], ["edge", "Answer at the edge"]], (value) => {
      cors.mode = value;
      fields.hidden = value !== "edge";
      touch();
    }, "CORS mode"),
    errors.render("cors"),
    fields,
  );
}

function previewPanel(state, run) {
  const result = el("div.preview-result");
  const values = state.preview;
  const node = el(
    "div.preview",
    el("h3.subhead", "Preview a preflight"),
    el(
      "div.field-grid",
      field("Origin", input(values.origin, (value) => { values.origin = value; run(); }, { class: "input mono", placeholder: "https://app.example.com" })),
      field("Method", input(values.method, (value) => { values.method = value; run(); })),
      field("Path", input(values.path, (value) => { values.path = value; run(); }, { class: "input mono" })),
      field("Request headers", input(values.request_headers, (value) => { values.request_headers = value; run(); }, { placeholder: "content-type" })),
    ),
    result,
  );
  return {
    node,
    show(preview) {
      if (!values.origin.trim()) {
        result.replaceChildren(el("p.hint", "Enter an origin to see the answer."));
        return;
      }
      if (!preview) {
        result.replaceChildren(el("p.hint", "Fix the CORS errors above to see a preview."));
        return;
      }
      result.replaceChildren(
        el("p", el("strong", preview.status ? `${preview.status}. ` : ""), OUTCOMES[preview.outcome]),
        preview.headers.length > 0
          ? el("dl.preview-headers", preview.headers.map(([name, value]) => el("div", el("dt.mono", name), el("dd.mono", value))))
          : null,
      );
    },
  };
}

function ruleTable(rules, side, touch, errors, onChange) {
  const holder = el("div");
  const draw = () => {
    const list = rules();
    const condition = (rule) => {
      const when = { ...rule.when };
      const tidy = () => {
        if (!when.pattern) {
          delete when.pattern;
          delete when.match_type;
        } else {
          when.match_type ??= "prefix";
        }
        if (!when.methods?.length) delete when.methods;
        if (!when.status) delete when.status;
        if (Object.keys(when).length === 0) delete rule.when;
        else rule.when = { ...when };
        touch();
      };
      return el(
        "div.rule-when",
        el(
          "div.action-control",
          select(when.match_type ?? "prefix", MATCH_TYPES, (value) => { when.match_type = value; tidy(); }, { "aria-label": "Path match" }),
          input(when.pattern ?? "", (value) => { when.pattern = value.trim(); tidy(); }, { class: "input mono", placeholder: "Any path", "aria-label": "Path" }),
        ),
        el(
          "div.action-control",
          input(commaList(when.methods), (value) => { when.methods = parseList(value); tidy(); }, { placeholder: "Any method", "aria-label": "Methods" }),
          side === "response" &&
            input(when.status ?? "", (value) => { when.status = value.trim(); tidy(); }, { placeholder: "Any status, 5xx", "aria-label": "Status" }),
        ),
      );
    };
    holder.replaceChildren(
      list.length === 0
        ? el("p.hint", "No rules.")
        : table(
            [
              {
                title: "Operation",
                cell: (rule) => select(rule.op, OPS, (value) => {
                  rule.op = value;
                  if (value === "remove") delete rule.value;
                  draw();
                  touch();
                }, { "aria-label": "Operation" }),
              },
              {
                title: "Header",
                cell: (rule) => el(
                  "div",
                  input(rule.name, (value) => { rule.name = value; touch(); }, { class: "input mono", "aria-label": "Header name", placeholder: rule.op === "remove" ? "X-Powered-By or X-Debug-*" : "X-Frame-Options" }),
                  errors.render(`headers.${side}[${rule[INDEX]}]`),
                ),
              },
              {
                title: "Value",
                cell: (rule) => rule.op === "remove"
                  ? el("span.hint", "None")
                  : input(rule.value ?? "", (value) => { rule.value = value; touch(); }, { class: "input mono", "aria-label": "Header value", placeholder: "{client_ip}" }),
              },
              { title: "When", cell: condition },
              {
                title: "",
                cell: (rule) => button("", async () => {
                  onChange(list.filter((other) => other !== rule));
                  draw();
                  touch();
                }, { name: "bx-x", title: "Remove this rule", kind: "quiet" }),
              },
            ],
            list.map((rule, index) => Object.assign(rule, { [INDEX]: index })),
          ),
      button("Add rule", async () => {
        onChange([...list, { op: "set", name: "", value: "" }]);
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
  };
  draw();
  return { node: holder, draw };
}

function headersSection(headers, touch, errors) {
  const request = ruleTable(() => headers.request, "request", touch, errors, (rules) => { headers.request = rules; });
  const response = ruleTable(() => headers.response, "response", touch, errors, (rules) => { headers.response = rules; });
  return {
    node: section(
      "Header rules",
      "Values may use {client_ip}, {country}, {ray_id}, {ja4}, {scheme}, {host} and {domain}. Forwarding headers such as X-Forwarded-For cannot be changed.",
      field("Security headers", segmented(headers.security_preset, [["off", "Off"], ["basic", "Basic"], ["strict", "Strict"]], (value) => {
        headers.security_preset = value;
        touch();
      }, "Security preset"), "Basic adds X-Content-Type-Options, Referrer-Policy and X-Frame-Options; strict adds HSTS and Cross-Origin-Opener-Policy. They fill only headers the backend did not send."),
      toggle(headers.apply_to_errors, (value) => { headers.apply_to_errors = value; touch(); }, "Apply response rules to DitchDDoS's own errors"),
      el("h3.subhead", "Request, sent to the backend"),
      request.node,
      el("h3.subhead", "Response, sent to the visitor"),
      response.node,
    ),
  };
}

export async function render(root, [name]) {
  let domains;
  try {
    domains = await api.domains();
  } catch (err) {
    root.append(notice("bad", "Domains could not be loaded", err.message));
    return null;
  }
  if (domains.length === 0) {
    root.append(header("CORS & headers"), empty("No domains yet", "Add a domain first.", addDomainLink()));
    return null;
  }

  let view = domains.find(({ domain }) => domain.domain === name) ?? domains[0];
  const current = view.domain.domain;
  const body = el("div");
  const state = { preview: { origin: "", method: "POST", path: "/", request_headers: "content-type" }, errors: [] };
  let timer = null;
  let previewer = null;
  const general = el("div");

  const errors = {
    holders: new Map(),
    render(key) {
      const holder = el("ul.inline-errors", { role: "alert" });
      this.holders.set(key, holder);
      return holder;
    },
    show(list) {
      const { byRule, general: rest } = groupErrors(list);
      for (const [key, holder] of this.holders) {
        const messages = key === "cors" ? rest.filter((message) => message.startsWith("cors")) : byRule.get(key) ?? [];
        holder.replaceChildren(...messages.map((message) => el("li", message)));
      }
      general.replaceChildren(
        ...rest.filter((message) => !message.startsWith("cors")).map((message) => notice("bad", "This domain has an error", message)),
      );
    },
  };

  async function check() {
    try {
      const preview = state.preview.origin.trim() ? state.preview : undefined;
      const report = await api.edgeCheck(view.domain, preview);
      errors.show(report.errors);
      previewer?.show(report.preview);
    } catch (err) {
      general.replaceChildren(notice("bad", "The rules could not be checked", err.message));
    }
  }
  const scheduleCheck = () => {
    clearTimeout(timer);
    timer = setTimeout(check, CHECK_DELAY_MS);
  };

  const form = editor(async () => {
    view = await api.updateDomain(current, view.domain, view.revision);
    toast("CORS and header rules saved");
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });
  const touch = () => {
    form.touch();
    scheduleCheck();
  };

  function draw() {
    errors.holders.clear();
    previewer = previewPanel(state, scheduleCheck);
    const headersPart = headersSection(view.domain.headers, touch, errors);
    clear(body).append(
      general,
      corsSection(view.domain.cors, touch, errors, previewer.node),
      headersPart.node,
    );
    check();
  }

  form.onDiscard(async () => {
    const fresh = await api.domains();
    view = fresh.find(({ domain }) => domain.domain === current);
    form.clean();
    draw();
  });
  draw();

  root.append(
    header("CORS & headers", "Answered and rewritten at the edge, for one domain at a time.", domainPicker(domains, current, "edge")),
    body,
    form.bar,
  );
  return () => {
    clearTimeout(timer);
    form.clean();
  };
}
