import { api } from "../api.js";
import { addBanDialog } from "../bans.js";
import { clear, el } from "../dom.js";
import { ruleCell, ruleName, rulePage } from "../explain.js";
import { dateTime } from "../format.js";
import {
  actionName,
  advanced,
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
import { keyExchangeName } from "../stats.js";
import { t } from "../i18n.js";

const MODES = [["off", t("Off")], ["overall", t("Overall")], ["full", t("Full")]];
const MODE_HINTS = {
  off: t("Nothing is recorded, and no database connection is made."),
  overall: t("Per-domain totals, written every 10 seconds."),
  full: t("Totals plus one row for every request, which costs the most storage."),
};
const ACTIONS = [["", t("Any action")], ["stopped", t("Every stopped request")], ["pass", t("Allow")], ["challenge", t("Challenge")], ["drop", t("Block")], ["full-drop", t("Block and ban")]];
const PAGE_SIZE = 100;

export function telemetrySection(telemetry) {
  const hint = el("p.hint", MODE_HINTS[telemetry.mode]);
  const draft = { ...telemetry, postgres_url: "" };

  return section(
    t("Statistics and request logs"),
    t("What is recorded for the Overview and Analytics, where, and for how long. Retention deletes older rows; 0 keeps them forever."),
    field(t("Record"), segmented(telemetry.mode, MODES, (value) => {
      draft.mode = value;
      hint.textContent = MODE_HINTS[value];
    }, t("Recording mode"))),
    hint,
    el(
      "div.field-grid",
      field(t("Keep totals for (hours)"), numberInput(draft.overall_retention_hours, (value) => { draft.overall_retention_hours = value; })),
      field(t("Keep request logs for (hours)"), numberInput(draft.full_retention_hours, (value) => { draft.full_retention_hours = value; })),
      field(
        t("Keep hourly history for (days)"),
        numberInput(draft.history_retention_days ?? 400, (value) => { draft.history_retention_days = value; }),
        t("Hourly totals per domain and node, for ranges up to a year after the totals above are deleted."),
      ),
    ),
    field(
      t("PostgreSQL address"),
      input("", (value) => { draft.postgres_url = value; }, {
        type: "password",
        autocomplete: "off",
        placeholder: telemetry.database_configured ? t("Saved. Leave empty to keep it.") : "postgres://user:password@host/db",
      }),
    ),
    button(t("Save statistics settings"), async () => {
      const saved = await api.updateTelemetry(draft);
      draft.database_configured = saved.telemetry.database_configured;
      toast(t("Statistics settings saved"));
    }, { kind: "primary" }),
  );
}

function addJa4(row) {
  const choice = { scope: "domain" };
  formDialog({
    title: t("Treat this TLS fingerprint as a tool"),
    intro: t("A client sending it while claiming to be a browser then counts as a JA4 mismatch."),
    fields: [
      el("p.mono", row.ja4_hash),
      el("p.hint", t("The part compared is {ja4_hash}.", { ja4_hash: ja4Stack(row.ja4_hash) })),
      field(t("Add it for"), select("domain", [["domain", t("{domain} only", { domain: row.domain })], ["all", t("Every domain")]], (value) => {
        choice.scope = value;
      })),
    ],
    submit: t("Add fingerprint"),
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
        if (!view) throw new Error(t("{domain} is no longer configured.", { domain: row.domain }));
        const list = view.domain.waf.anti_bot.ja4_tool_fingerprints;
        if (!known(list)) {
          list.push(row.ja4_hash);
          await api.updateDomain(row.domain, view.domain, view.revision);
        }
      }
      toast(t("Fingerprint added"));
    },
  });
}

// Why the request got its answer, in words, with the way to the setting behind it.
function reason(row) {
  const id = row.matched_rule_id;
  if (!id || row.action_taken === "pass") return "";
  const page = rulePage(id);
  return el(
    "p.log-reason",
    el("strong", `${actionName(row.action_taken)}: ${ruleName(id)}`),
    page && el("a", { href: `#/d/${encodeURIComponent(row.domain)}/${page}` }, t("Open this setting")),
  );
}

function detailRow(row) {
  return el(
    "dl.log-detail",
    el("div", el("dt", t("User-Agent")), el("dd", row.user_agent ?? t("None sent"))),
    row.key_exchange
      ? el("div", el("dt", t("TLS key exchange")), el("dd", keyExchangeName(row.key_exchange)))
      : "",
    el(
      "div",
      el("dt", "JA4"),
      el(
        "dd",
        el("span.mono", row.ja4_hash ?? t("Not over TLS")),
        row.ja4_hash && button(t("Add as a tool fingerprint"), async () => addJa4(row), { kind: "quiet", name: "bx-fingerprint" }),
      ),
    ),
    el("div", el("dt", t("Node")), el("dd", row.node_id)),
    el("div", el("dt", t("Network")), el("dd", asnLookup(row))),
  );
}

// Asked on demand from the panel only; nothing on the request path queries RIPEstat.
function asnLookup(row) {
  const out = el("div.asn-lookup", row.asn ? el("span.mono", `${row.asn} `) : "");
  out.append(button(t("Which AS is this address?"), async () => {
    try {
      const found = await api.lookupAsn(row.client_ip);
      out.replaceChildren(found.asns.length === 0
        ? el("span.hint", t("RIPEstat knows no AS announcing {client_ip}.", { client_ip: row.client_ip }))
        : el(
            "ul.asn-list",
            found.asns.map((asn) => el(
              "li",
              el("span.mono", asn.name),
              asn.holder ? ` ${asn.holder}` : "",
              found.prefix ? el("span.hint", ` · ${found.prefix}`) : "",
              asn.configured
                ? el("span.hint", t(" · already an ASN set"))
                : button(t("Add this AS"), () => addAsn(asn), { kind: "quiet", name: "bx-plus" }),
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
    title: t("Add {name}", { name: asn.name }),
    intro: t("Its announced prefixes are fetched from RIPEstat into an ASN set, which WAF rules and XDP can then use."),
    fields: [
      asn.holder ? el("p", asn.holder) : null,
      field(t("Also put it in the group"), input("", (value) => { choice.group = value.trim(); }, { placeholder: t("None, or a name such as hosting") })),
    ],
    submit: t("Add AS"),
    onSubmit: async () => {
      await api.addAsn(asn.name, choice.group || null);
      toast(t("{name} added; its set is being fetched", { name: asn.name }));
    },
  });
}

const MATCH_PATH = (path) => path.split("?")[0] || "/";

// Applies one change to a domain's saved rules, after asking, so a log row can become a rule.
async function changeDomain(name, { title, body, action, change, done }) {
  const sure = await confirmDialog({ title, body, action, danger: false });
  if (!sure) return;
  const view = (await api.domains()).find(({ domain }) => domain.domain === name);
  if (!view) throw new Error(t("{name} is no longer configured.", { name }));
  const note = change(view.domain);
  await api.updateDomain(name, view.domain, view.revision);
  toast(note ? `${done} ${note}` : done);
}

function quickActions(row, sets) {
  const ip = row.client_ip;
  const hasSet = (category, name) => sets.some((set) => set.category === category && set.name.toLowerCase() === name.toLowerCase());
  return el(
    "div.log-actions",
    button(t("Always allow this IP"), () => changeDomain(row.domain, {
      title: t("Always allow {ip} on {domain}?", { ip, domain: row.domain }),
      body: t("It goes on the domain's allow list and skips every WAF rule there."),
      action: t("Allow IP"),
      change: (domain) => {
        if (!domain.waf.ip_whitelist.includes(ip)) domain.waf.ip_whitelist.push(ip);
      },
      done: t("{ip} is allowed on {domain}.", { ip, domain: row.domain }),
    }), { kind: "quiet", name: "bx-check-shield" }),
    button(t("Block this IP"), () => changeDomain(row.domain, {
      title: t("Block {ip} on {domain}?", { ip, domain: row.domain }),
      body: t("It goes on the domain's block list. To drop it at L3 on every domain, ban it instead."),
      action: t("Block IP"),
      change: (domain) => {
        if (!domain.waf.ip_blacklist.includes(ip)) domain.waf.ip_blacklist.push(ip);
      },
      done: t("{ip} is blocked on {domain}.", { ip, domain: row.domain }),
    }), { kind: "quiet", name: "bx-block" }),
    row.asn && button(t("Block {asn}", { asn: row.asn }), async () => {
      if (!hasSet("asn", row.asn)) await api.addAsn(row.asn, null).catch(() => {});
      await changeDomain(row.domain, {
        title: t("Block {asn} on {domain}?", { asn: row.asn, domain: row.domain }),
        body: t("Every address that AS announces is refused on this domain. Its prefixes are fetched from RIPEstat if they are not loaded yet."),
        action: t("Block AS"),
        change: (domain) => {
          domain.waf.asn_rules ??= {};
          domain.waf.asn_rules[row.asn] = "drop";
        },
        done: t("{asn} is blocked on {domain}.", { asn: row.asn, domain: row.domain }),
      });
    }, { kind: "quiet", name: "bx-network-chart" }),
    row.country_code && button(t("Block {country_code}", { country_code: row.country_code }), () => changeDomain(row.domain, {
      title: t("Block visitors from {country_code} on {domain}?", { country_code: row.country_code, domain: row.domain }),
      body: t("Decided from the country sets under IP sets."),
      action: t("Block country"),
      change: (domain) => {
        domain.waf.geoip_rules[row.country_code] = "drop";
        return hasSet("geoip", row.country_code) ? "" : t("Load the {country_code} set under IP sets, or nobody matches.", { country_code: row.country_code });
      },
      done: t("{country_code} is blocked on {domain}.", { country_code: row.country_code, domain: row.domain }),
    }), { kind: "quiet", name: "bx-globe" }),
    button(t("Block this path"), () => changeDomain(row.domain, {
      title: t("Block {url_path} on {domain}?", { url_path: MATCH_PATH(row.url_path), domain: row.domain }),
      body: t("A custom path rule refuses this exact path to everyone. Edit it under WAF rules to allow some sources."),
      action: t("Create path rule"),
      change: (domain) => {
        const rules = domain.waf.path_filter.custom_rules;
        const used = new Set(rules.map((rule) => rule.id));
        let index = 1;
        while (used.has(`path-${index}`)) index += 1;
        rules.push({ id: `path-${index}`, match_type: "exact", pattern: MATCH_PATH(row.url_path), allowed_sources: [], action: "drop" });
      },
      done: t("{url_path} is blocked on {domain}.", { url_path: MATCH_PATH(row.url_path), domain: row.domain }),
    }), { kind: "quiet", name: "bx-link-alt" }),
  );
}

// The request log, for every domain or one. With `domain`, its filter is fixed.
export function logViewer({ domain = null, ip = "" } = {}) {
  const filters = { domain: domain ?? "", ip, path: "", country: "", asn: "", action: "", rule: "" };
  const results = el("div");
  const message = el("div");
  const more = el("div");
  const form = el("form.log-filters");
  let rows = [];
  let sets = [];

  // Built when it is opened, since most rows never are.
  function requestCell(row) {
    const cell = el("details.log-request", el("summary", el("span.mono", `${row.method} ${row.url_path}`)));
    cell.addEventListener("toggle", () => {
      for (const part of [reason(row), quickActions(row, sets), detailRow(row)]) cell.append(part);
    }, { once: true });
    return cell;
  }

  function drawRows(fresh) {
    if (rows.length === 0) {
      clear(results);
      results.append(empty(t("No requests match"), t("Change the filters, or record in Full mode under Settings to keep request logs.")));
      return;
    }
    const frame = table(
      [
        { title: t("Time"), card: "bare", cell: (row) => el("span.nowrap", dateTime(row.timestamp)) },
        !domain && { title: t("Domain"), cell: (row) => el("a.row-link", { href: `#/d/${encodeURIComponent(row.domain)}/logs` }, row.domain) },
        {
          title: t("Client"),
          card: "bare",
          mono: true,
          cell: (row) => (row.proxy_ip ? el("span", row.client_ip, el("span.hint", t(" via {proxy}", { proxy: row.proxy_ip }))) : row.client_ip),
        },
        { title: t("Country"), card: "bare", cell: (row) => row.country_code ?? "" },
        {
          title: t("Request"),
          card: "head",
          cell: requestCell,
        },
        {
          title: t("Result"),
          card: "bare",
          cell: (row) =>
            el("span.log-result", { "data-action": row.action_taken }, `${actionName(row.action_taken)}, ${row.status_code}`),
        },
        { title: t("Reason"), card: "bare", cell: (row) => ruleCell(row.matched_rule_id) },
        {
          title: "",
          card: "bare",
          cell: (row) =>
            button("", () => banClient(row.client_ip), {
              kind: "quiet",
              name: "bx-block",
              title: t("Ban {client_ip} on every domain", { client_ip: row.client_ip }),
            }),
        },
      ].filter(Boolean),
      fresh,
    );
    const drawn = fresh.length < rows.length && results.querySelector("tbody");
    if (drawn) {
      drawn.append(...frame.querySelectorAll("tbody > tr"));
      return;
    }
    clear(results);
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
      drawRows(page.rows);
      more.replaceChildren(
        page.rows.length === PAGE_SIZE
          ? button(t("Show older requests"), () => search({ older: true }))
          : "",
      );
    } catch (err) {
      clear(results);
      clear(more);
      message.replaceChildren(notice("warn", t("Request logs are unavailable"), err.message));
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
      domain ? "" : field(t("Domain"), select("", [["", t("Any domain")], ...domains.map(({ domain: entry }) => [entry.domain, entry.domain])], set("domain"))),
      field(t("Result"), select("", ACTIONS, (value) => {
        filters.action = value;
        search();
      })),
      field(t("IP or subnet"), input(filters.ip, set("ip"), { class: "input mono" })),
      field(t("Path contains"), input("", set("path"), { class: "input mono" })),
      el("button.button.button-primary", { type: "submit" }, t("Search")),
      advanced(
        t("More filters"),
        el(
          "div.field-grid",
          field(t("Country"), input("", set("country"), { maxlength: 8, placeholder: "DE" })),
          field("AS", input("", set("asn"), { class: "input mono", maxlength: 12, placeholder: "AS16509" })),
          field(t("Rule"), input("", set("rule"), { class: "input mono", placeholder: "bot:cli-tool" })),
        ),
      ),
    );
    await search();
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    search();
  });

  return {
    node: el("section.panel.logs", el("div.panel-head", el("h2", t("Request logs")), el("p.hint", t("Newest first. Open a request for its details and to turn it into a rule."))), form, message, results, more),
    start,
  };
}
