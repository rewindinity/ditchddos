import { api } from "../api.js";
import { addBanDialog } from "../bans.js";
import { clear, el } from "../dom.js";
import { dateTime } from "../format.js";
import {
  actionName,
  button,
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

function settingsSection(telemetry) {
  const hint = el("p.hint", MODE_HINTS[telemetry.mode]);
  const draft = { ...telemetry, postgres_url: "" };

  return section(
    "Recording",
    "Retention deletes older rows. Use 0 to keep them forever.",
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
    button("Save recording settings", async () => {
      const saved = await api.updateTelemetry(draft);
      draft.database_configured = saved.telemetry.database_configured;
      toast("Recording settings saved");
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

export async function render(root) {
  const filters = { domain: "", ip: "", path: "", country: "", asn: "", action: "", rule: "" };
  const results = el("div");
  const message = el("div");
  const more = el("div");
  let rows = [];

  function drawRows() {
    clear(results);
    if (rows.length === 0) {
      results.append(empty("No requests match", "Change the filters, or record in Full mode to keep request logs."));
      return;
    }
    results.append(
      table(
        [
          { title: "Time", cell: (row) => dateTime(row.timestamp) },
          { title: "Domain", cell: (row) => row.domain },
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
                title: `Ban ${row.client_ip}`,
              }),
          },
        ],
        rows,
      ),
    );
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

  let settings;
  let domains = [];
  try {
    [settings, domains] = await Promise.all([api.settings(), api.domains()]);
  } catch (err) {
    failure(err);
    return null;
  }

  root.append(
    header("Statistics & logs", null),
    settingsSection(settings.telemetry),
    el(
      "section.logs",
      el("h2", "Request logs"),
      el(
        "form.log-filters",
        {
          onsubmit: (event) => {
            event.preventDefault();
            search();
          },
        },
        field("Domain", select("", [["", "Any domain"], ...domains.map(({ domain }) => [domain.domain, domain.domain])], set("domain"))),
        field("IP or subnet", input("", set("ip"), { class: "input mono" })),
        field("Path contains", input("", set("path"), { class: "input mono" })),
        field("Country", input("", set("country"), { maxlength: 8 })),
        field("AS", input("", set("asn"), { class: "input mono", maxlength: 12, placeholder: "AS16509" })),
        field("Action", select("", ACTIONS, set("action"))),
        field("Rule", input("", set("rule"), { class: "input mono" })),
        el("button.button.button-primary", { type: "submit" }, "Search"),
      ),
      message,
      results,
      more,
    ),
  );

  await search();
  return null;
}
