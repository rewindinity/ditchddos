import { api } from "../api.js";
import { addBanDialog } from "../bans.js";
import { clear, el } from "../dom.js";
import { dateTime } from "../format.js";
import {
  actionName,
  button,
  confirmDialog,
  empty,
  failure,
  field,
  formDialog,
  header,
  ja4Stack,
  input,
  notice,
  numberInput,
  section,
  segmented,
  select,
  table,
  toast,
} from "../ui.js";

const MODES = [["off", "Off"], ["overall", "Overall"], ["full", "Full"]];
const MODE_HINTS = {
  off: "Nothing is recorded, and no database connection is made.",
  overall: "Per-domain totals, written every 10 seconds.",
  full: "Totals plus one row for every request, which costs the most storage.",
};
const ACTIONS = [["", "Any action"], ["pass", "Allow"], ["challenge", "Challenge"], ["drop", "Block"], ["full-drop", "Block and ban"]];
const PAGE_SIZE = 100;

export function telemetrySection(telemetry) {
  const hint = el("p.hint", MODE_HINTS[telemetry.mode]);
  const draft = { ...telemetry, postgres_url: "" };

  return section(
    "Statistics and request logs",
    "What is recorded for the Overview and Analytics, where, and for how long. Retention deletes older rows; 0 keeps them forever.",
    field("Record", segmented(telemetry.mode, MODES, (value) => {
      draft.mode = value;
      hint.textContent = MODE_HINTS[value];
    }, "Recording mode")),
    hint,
    el(
      "div.field-grid",
      field("Keep totals for (hours)", numberInput(draft.overall_retention_hours, (value) => { draft.overall_retention_hours = value; })),
      field("Keep request logs for (hours)", numberInput(draft.full_retention_hours, (value) => { draft.full_retention_hours = value; })),
    ),
    field(
      "PostgreSQL address",
      input("", (value) => { draft.postgres_url = value; }, {
        type: "password",
        autocomplete: "off",
        placeholder: telemetry.database_configured ? "Saved. Leave empty to keep it." : "postgres://user:password@host/db",
      }),
    ),
    button("Save statistics settings", async () => {
      const saved = await api.updateTelemetry(draft);
      draft.database_configured = saved.telemetry.database_configured;
      toast("Statistics settings saved");
    }, { kind: "primary" }),
  );
}

function addJa4(row) {
  const choice = { scope: "domain" };
  formDialog({
    title: "Treat this TLS fingerprint as a tool",
    intro: "A client sending it while claiming to be a browser then counts as a JA4 mismatch.",
    fields: [
      el("p.mono", row.ja4_hash),
      el("p.hint", `The part compared is ${ja4Stack(row.ja4_hash)}.`),
      field("Add it for", select("domain", [["domain", `${row.domain} only`], ["all", "Every domain"]], (value) => {
        choice.scope = value;
      })),
    ],
    submit: "Add fingerprint",
    onSubmit: async () => {
      const stack = ja4Stack(row.ja4_hash);
      const known = (list) => list.some((entry) => ja4Stack(entry) === stack);
      if (choice.scope === "all") {
        const settings = await api.settings();
        if (!known(settings.ja4_tool_fingerprints)) {
          await api.updateJa4([...settings.ja4_tool_fingerprints, row.ja4_hash]);
        }
      } else {
        const view = (await api.domains()).find(({ domain }) => domain.domain === row.domain);
        if (!view) throw new Error(`${row.domain} is no longer configured.`);
        const list = view.domain.waf.anti_bot.ja4_tool_fingerprints;
        if (!known(list)) {
          list.push(row.ja4_hash);
          await api.updateDomain(row.domain, view.domain, view.revision);
        }
      }
      toast("Fingerprint added");
    },
  });
}

function detailRow(row) {
  return el(
    "dl.log-detail",
    el("div", el("dt", "User-Agent"), el("dd", row.user_agent ?? "None sent")),
    el(
      "div",
      el("dt", "JA4"),
      el(
        "dd",
        el("span.mono", row.ja4_hash ?? "Not over TLS"),
        row.ja4_hash && button("Add as a tool fingerprint", async () => addJa4(row), { kind: "quiet", name: "bx-fingerprint" }),
      ),
    ),
    el("div", el("dt", "Node"), el("dd", row.node_id)),
    el("div", el("dt", "Network"), el("dd", asnLookup(row))),
  );
}

// Asked on demand from the panel only; nothing on the request path queries RIPEstat.
function asnLookup(row) {
  const out = el("div.asn-lookup", row.asn ? el("span.mono", `${row.asn} `) : "");
  out.append(button("Which AS is this address?", async () => {
    try {
      const found = await api.lookupAsn(row.client_ip);
      out.replaceChildren(found.asns.length === 0
        ? el("span.hint", `RIPEstat knows no AS announcing ${row.client_ip}.`)
        : el(
            "ul.asn-list",
            found.asns.map((asn) => el(
              "li",
              el("span.mono", asn.name),
              asn.holder ? ` ${asn.holder}` : "",
              found.prefix ? el("span.hint", ` · ${found.prefix}`) : "",
              asn.configured
                ? el("span.hint", " · already an ASN set")
                : button("Add this AS", () => addAsn(asn), { kind: "quiet", name: "bx-plus" }),
            )),
          ));
    } catch (err) {
      toast(err.message, "bad");
    }
  }, { kind: "quiet", name: "bx-network-chart" }));
  return out;
}

function addAsn(asn) {
  const choice = { group: "" };
  formDialog({
    title: `Add ${asn.name}`,
    intro: "Its announced prefixes are fetched from RIPEstat into an ASN set, which WAF rules and XDP can then use.",
    fields: [
      asn.holder ? el("p", asn.holder) : null,
      field("Also put it in the group", input("", (value) => { choice.group = value.trim(); }, { placeholder: "None, or a name such as hosting" })),
    ],
    submit: "Add AS",
    onSubmit: async () => {
      await api.addAsn(asn.name, choice.group || null);
      toast(`${asn.name} added; its set is being fetched`);
    },
  });
}

const MATCH_PATH = (path) => path.split("?")[0] || "/";

// Applies one change to a domain's saved rules, after asking, so a log row can become a rule.
async function changeDomain(name, { title, body, action, change, done }) {
  const sure = await confirmDialog({ title, body, action, danger: false });
  if (!sure) return;
  const view = (await api.domains()).find(({ domain }) => domain.domain === name);
  if (!view) throw new Error(`${name} is no longer configured.`);
  const note = change(view.domain);
  await api.updateDomain(name, view.domain, view.revision);
  toast(note ? `${done} ${note}` : done);
}

function quickActions(row, sets) {
  const ip = row.client_ip;
  const hasSet = (category, name) => sets.some((set) => set.category === category && set.name.toLowerCase() === name.toLowerCase());
  return el(
    "div.log-actions",
    button("Always allow this IP", () => changeDomain(row.domain, {
      title: `Always allow ${ip} on ${row.domain}?`,
      body: "It goes on the domain's allow list and skips every WAF rule there.",
      action: "Allow IP",
      change: (domain) => {
        if (!domain.waf.ip_whitelist.includes(ip)) domain.waf.ip_whitelist.push(ip);
      },
      done: `${ip} is allowed on ${row.domain}.`,
    }), { kind: "quiet", name: "bx-check-shield" }),
    button("Block this IP", () => changeDomain(row.domain, {
      title: `Block ${ip} on ${row.domain}?`,
      body: "It goes on the domain's block list. To drop it at L3 on every domain, ban it instead.",
      action: "Block IP",
      change: (domain) => {
        if (!domain.waf.ip_blacklist.includes(ip)) domain.waf.ip_blacklist.push(ip);
      },
      done: `${ip} is blocked on ${row.domain}.`,
    }), { kind: "quiet", name: "bx-block" }),
    row.asn && button(`Block ${row.asn}`, async () => {
      if (!hasSet("asn", row.asn)) await api.addAsn(row.asn, null).catch(() => {});
      await changeDomain(row.domain, {
        title: `Block ${row.asn} on ${row.domain}?`,
        body: "Every address that AS announces is refused on this domain. Its prefixes are fetched from RIPEstat if they are not loaded yet.",
        action: "Block AS",
        change: (domain) => {
          domain.waf.asn_rules ??= {};
          domain.waf.asn_rules[row.asn] = "drop";
        },
        done: `${row.asn} is blocked on ${row.domain}.`,
      });
    }, { kind: "quiet", name: "bx-network-chart" }),
    row.country_code && button(`Block ${row.country_code}`, () => changeDomain(row.domain, {
      title: `Block visitors from ${row.country_code} on ${row.domain}?`,
      body: "Decided from the country sets under IP sets.",
      action: "Block country",
      change: (domain) => {
        domain.waf.geoip_rules[row.country_code] = "drop";
        return hasSet("geoip", row.country_code) ? "" : `Load the ${row.country_code} set under IP sets, or nobody matches.`;
      },
      done: `${row.country_code} is blocked on ${row.domain}.`,
    }), { kind: "quiet", name: "bx-globe" }),
    button("Block this path", () => changeDomain(row.domain, {
      title: `Block ${MATCH_PATH(row.url_path)} on ${row.domain}?`,
      body: "A custom path rule refuses this exact path to everyone. Edit it under WAF rules to allow some sources.",
      action: "Create path rule",
      change: (domain) => {
        const rules = domain.waf.path_filter.custom_rules;
        const used = new Set(rules.map((rule) => rule.id));
        let index = 1;
        while (used.has(`path-${index}`)) index += 1;
        rules.push({ id: `path-${index}`, match_type: "exact", pattern: MATCH_PATH(row.url_path), allowed_sources: [], action: "drop" });
      },
      done: `${MATCH_PATH(row.url_path)} is blocked on ${row.domain}.`,
    }), { kind: "quiet", name: "bx-link-alt" }),
  );
}

// The request log, for every domain or one. With `domain`, its filter is fixed.
export function logViewer({ domain = null } = {}) {
  const filters = { domain: domain ?? "", ip: "", path: "", country: "", asn: "", action: "", rule: "" };
  const results = el("div");
  const message = el("div");
  const more = el("div");
  const form = el("form.log-filters");
  let rows = [];
  let sets = [];

  function drawRows() {
    clear(results);
    if (rows.length === 0) {
      results.append(empty("No requests match", "Change the filters, or record in Full mode under Settings to keep request logs."));
      return;
    }
    const frame = table(
      [
        { title: "Time", cell: (row) => el("span.nowrap", dateTime(row.timestamp)) },
        !domain && { title: "Domain", cell: (row) => el("a.row-link", { href: `#/d/${encodeURIComponent(row.domain)}/logs` }, row.domain) },
        {
          title: "Client",
          mono: true,
          cell: (row) => (row.proxy_ip ? el("span", row.client_ip, el("span.hint", ` via ${row.proxy_ip}`)) : row.client_ip),
        },
        { title: "Country", cell: (row) => row.country_code ?? "" },
        { title: "AS", mono: true, cell: (row) => row.asn ?? "" },
        {
          title: "Request",
          cell: (row) =>
            el(
              "details.log-request",
              el("summary", el("span.mono", `${row.method} ${row.url_path}`)),
              detailRow(row),
              quickActions(row, sets),
            ),
        },
        {
          title: "Result",
          cell: (row) =>
            el("span.log-result", { "data-action": row.action_taken }, `${actionName(row.action_taken)}, ${row.status_code}`),
        },
        { title: "Rule", mono: true, cell: (row) => row.matched_rule_id ?? "" },
        {
          title: "",
          cell: (row) =>
            button("", () => banClient(row.client_ip), {
              kind: "quiet",
              name: "bx-block",
              title: `Ban ${row.client_ip} on every domain`,
            }),
        },
      ].filter(Boolean),
      rows,
    );
    frame.classList.add("table-sticky");
    results.append(frame);
  }

  async function banClient(ip) {
    const { nodes } = await api.manualBans();
    addBanDialog({ target: ip, nodes });
  }

  async function search({ older = false } = {}) {
    clear(message);
    const query = Object.fromEntries(
      Object.entries(filters).filter(([, value]) => value.trim() !== ""),
    );
    query.limit = PAGE_SIZE;
    if (older && rows.length > 0) query.before = rows[rows.length - 1].id;

    try {
      const page = await api.logs(query);
      rows = older ? [...rows, ...page.rows] : page.rows;
      drawRows();
      more.replaceChildren(
        page.rows.length === PAGE_SIZE
          ? button("Show older requests", () => search({ older: true }))
          : "",
      );
    } catch (err) {
      clear(results);
      clear(more);
      message.replaceChildren(notice("warn", "Request logs are unavailable", err.message));
    }
  }

  const set = (key) => (value) => {
    filters[key] = value;
  };

  async function start() {
    let domains = [];
    try {
      [domains, sets] = await Promise.all([domain ? [] : api.domains(), api.ipSets().catch(() => [])]);
    } catch (err) {
      failure(err);
    }
    form.replaceChildren(
      !domain && field("Domain", select("", [["", "Any domain"], ...domains.map(({ domain: entry }) => [entry.domain, entry.domain])], set("domain"))),
      field("IP or subnet", input("", set("ip"), { class: "input mono" })),
      field("Path contains", input("", set("path"), { class: "input mono" })),
      field("Country", input("", set("country"), { maxlength: 8, placeholder: "DE" })),
      field("AS", input("", set("asn"), { class: "input mono", maxlength: 12, placeholder: "AS16509" })),
      field("Action", select("", ACTIONS, set("action"))),
      field("Rule", input("", set("rule"), { class: "input mono" })),
      el("button.button.button-primary", { type: "submit" }, "Search"),
    );
    await search();
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    search();
  });

  return {
    node: el("section.panel.logs", el("div.panel-head", el("h2", "Request logs"), el("p.hint", "Newest first. Open a request for its details and to turn it into a rule.")), form, message, results, more),
    start,
  };
}
