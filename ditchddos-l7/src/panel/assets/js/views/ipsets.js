import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { ago, count, dateTime } from "../format.js";
import { PRESET_SWITCHES } from "../presets.js";
import {
  button,
  confirmDialog,
  empty,
  field,
  formDialog,
  header,
  input,
  linesInput,
  notice,
  numberInput,
  section,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";

const CATEGORIES = [
  ["geoip", "Countries", "Named after the country code, such as PL.cidr."],
  ["malicious", "Malicious networks", "Lists such as Spamhaus DROP or Tor exits."],
  ["uptime", "Uptime monitors", "Addresses of the monitors you use."],
  ["proxies", "Trusted proxies", "Load balancers and CDNs that listeners.trusted_proxies may name."],
  ["asn", "Networks by AS", "AS16509.cidr for one AS, group-hosting.cidr for a group. WAF rules name them AS16509 or group:hosting."],
];

const SCHEDULE_CHOICES = [
  ["manual", "Manual"],
  ["1h", "Every 1 hour"],
  ["6h", "Every 6 hours"],
  ["12h", "Every 12 hours"],
  ["24h", "Every 24 hours"],
  ["7d", "Every 7 days"],
  ["cron", "Custom cron"],
];

function parseCronField(part, min, max) {
  const allowed = new Set();
  for (const piece of part.split(",")) {
    const [rangePart, stepPart] = piece.split("/");
    const step = stepPart ? Number(stepPart) : 1;
    if (!Number.isInteger(step) || step < 1) return null;
    let start = min;
    let end = max;
    if (rangePart !== "*") {
      if (rangePart.includes("-")) {
        const [a, b] = rangePart.split("-").map(Number);
        if (!Number.isInteger(a) || !Number.isInteger(b) || a < min || b > max || a > b) return null;
        start = a;
        end = b;
      } else {
        const val = Number(rangePart);
        if (!Number.isInteger(val) || val < min || val > max) return null;
        start = val;
        end = stepPart ? max : val;
      }
    }
    for (let v = start; v <= end; v += step) allowed.add(v === 7 && max === 7 ? 0 : v);
  }
  return allowed.size > 0 ? allowed : null;
}

function nextCronRuns(expr, countWanted = 5) {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const mins = parseCronField(parts[0], 0, 59);
  const hours = parseCronField(parts[1], 0, 23);
  const doms = parseCronField(parts[2], 1, 31);
  const months = parseCronField(parts[3], 1, 12);
  const dows = parseCronField(parts[4], 0, 7);
  if (!mins || !hours || !doms || !months || !dows) return null;
  const domWild = parts[2] === "*";
  const dowWild = parts[4] === "*";
  const out = [];
  const cur = new Date();
  cur.setUTCSeconds(0, 0);
  cur.setUTCMinutes(cur.getUTCMinutes() + 1);
  for (let steps = 0; steps < 525_600 && out.length < countWanted; steps += 1) {
    if (
      months.has(cur.getUTCMonth() + 1) &&
      hours.has(cur.getUTCHours()) &&
      mins.has(cur.getUTCMinutes())
    ) {
      const domMatch = doms.has(cur.getUTCDate());
      const dowMatch = dows.has(cur.getUTCDay());
      const dayOk = domWild && dowWild
        ? true
        : domWild
          ? dowMatch
          : dowWild
            ? domMatch
            : domMatch || dowMatch;
      if (dayOk) out.push(Math.floor(cur.getTime() / 1000));
    }
    cur.setUTCMinutes(cur.getUTCMinutes() + 1);
  }
  return out;
}

function scheduleToChoice(schedule) {
  if (!schedule || schedule === "manual") return { choice: "manual", cron: "0 */6 * * *" };
  if (schedule.every) {
    const known = ["1h", "6h", "12h", "24h", "7d"];
    if (known.includes(schedule.every)) return { choice: schedule.every, cron: "0 */6 * * *" };
  }
  if (schedule.cron) return { choice: "cron", cron: schedule.cron };
  return { choice: "24h", cron: "0 */6 * * *" };
}

function choiceToSchedule(choice, cronExpr) {
  if (choice === "manual") return "manual";
  if (choice === "cron") return { cron: cronExpr.trim() };
  return { every: choice };
}

function scheduleControls(initialSchedule, onChange) {
  const state = scheduleToChoice(initialSchedule);
  const preview = el("p.hint");
  const cronRow = el("div");
  const updatePreview = () => {
    if (state.choice !== "cron") {
      cronRow.hidden = true;
      preview.textContent = "";
      onChange(choiceToSchedule(state.choice, state.cron));
      return;
    }
    cronRow.hidden = false;
    const runs = nextCronRuns(state.cron, 5);
    preview.textContent = runs
      ? `Next 5 runs (UTC): ${runs.map((ts) => dateTime(ts)).join(" · ")}`
      : "Enter a 5-field cron expression (minute hour day month weekday).";
    onChange(choiceToSchedule(state.choice, state.cron));
  };
  cronRow.append(
    field(
      "Cron expression (UTC)",
      input(state.cron, (v) => {
        state.cron = v;
        updatePreview();
      }, { class: "input mono", placeholder: "15 */6 * * *" }),
    ),
    preview,
  );
  updatePreview();
  return el(
    "div",
    field(
      "Update schedule",
      select(state.choice, SCHEDULE_CHOICES, (v) => {
        state.choice = v;
        updatePreview();
      }),
    ),
    cronRow,
  );
}

function showHistoryDialog(title, records) {
  formDialog({
    title,
    fields: [
      records.length === 0
        ? empty("No runs recorded yet")
        : table(
            [
              { title: "When", cell: (r) => ago(r.at) },
              { title: "Trigger", cell: (r) => r.trigger },
              { title: "Outcome", cell: (r) => r.outcome },
              { title: "Entries", cell: (r) => count(r.entries ?? 0) },
              { title: "Detail", cell: (r) => r.error || r.held_reason || "OK" },
            ],
            [...records].reverse(),
            { rowKey: (r) => `${r.at}-${r.trigger}` },
          ),
    ],
    submit: "Close",
    onSubmit: async () => {},
  });
}

function feedStatusBadge(state) {
  if (!state) return statusDot("idle", "pending");
  if (state.held) return statusDot("warn", "held");
  if (state.last_error) return statusDot("bad", "failed");
  if (!state.last_success) return statusDot("idle", "stale");
  return statusDot("good", "ok");
}

function feedsSection(onChanged) {
  const box = el("div");

  const load = async () => {
    let view;
    try {
      view = await api.feeds();
    } catch (err) {
      clear(box).append(notice("bad", "Feeds could not be loaded", err.message));
      return;
    }

    const sources = view.sources ?? [];
    const presets = view.presets ?? [];
    const reportFeeds = new Map();
    for (const node of view.nodes ?? []) {
      for (const f of node.report?.feeds ?? []) {
        if (node.local || !reportFeeds.has(f.name)) reportFeeds.set(f.name, f);
      }
    }

    const openFeedDialog = (existing, idx = -1) => {
      const draft = existing
        ? structuredClone(existing)
        : {
            name: "",
            category: "malicious",
            url: "",
            format: "plain",
            schedule: { every: "12h" },
          };
      formDialog({
        title: existing ? `Edit feed ${existing.name}` : "Add custom URL feed",
        fields: [
          field("Feed name", input(draft.name, (v) => { draft.name = v.trim(); }, { required: true, class: "input mono", placeholder: "my-blocklist" })),
          field("Category", select(draft.category ?? "malicious", [
            ["malicious", "Malicious networks"],
            ["uptime", "Uptime monitors"],
            ["proxies", "Trusted proxies"],
            ["geoip", "Countries"],
          ], (v) => { draft.category = v; })),
          field("URL (HTTPS)", input(draft.url ?? "", (v) => { draft.url = v.trim(); }, { required: !draft.preset, class: "input mono", placeholder: "https://example.com/list.cidr" })),
          field("Format", select(draft.format ?? "plain", [
            ["plain", "Plain .cidr / IP-range lines"],
            ["columns", "First IP/prefix column per line"],
            ["csv", "Country CSV database"],
            ["archive", "Country .tar.gz / .zip archive"],
          ], (v) => { draft.format = v; })),
          scheduleControls(draft.schedule, (sched) => { draft.schedule = sched; }),
          toggle(
            Array.isArray(draft.layers) && draft.layers.length === 1 && draft.layers[0] === "xdp",
            (xdpOnly) => { draft.layers = xdpOnly ? ["xdp"] : null; },
            "Load into XDP only (keep large drop list out of L7 memory)",
          ),
        ],
        submit: existing ? "Save feed" : "Add feed",
        onSubmit: async () => {
          const next = [...sources];
          if (idx >= 0) next[idx] = draft;
          else next.push(draft);
          await api.saveFeeds({ fetch_on: view.fetch_on, sources: next });
          toast(`Saved feed ${draft.name}`);
          await load();
          onChanged();
        },
      });
    };

    const addPresetDialog = () => {
      let chosen = presets[0]?.name ?? "hetrixtools";
      formDialog({
        title: "Add built-in preset feed",
        fields: [
          field(
            "Preset",
            select(
              chosen,
              presets.map((p) => [p.name, `${p.name} (${p.category}, every ${p.every})`]),
              (v) => { chosen = v; },
            ),
          ),
        ],
        submit: "Add preset",
        onSubmit: async () => {
          if (sources.some((s) => s.name === chosen)) {
            toast(`${chosen} is already configured`, "warn");
            return;
          }
          const next = [...sources, { name: chosen, preset: chosen }];
          await api.saveFeeds({ fetch_on: view.fetch_on, sources: next });
          toast(`Added preset ${chosen}`);
          await load();
          onChanged();
        },
      });
    };

    clear(box).append(
      el(
        "div.table-tools",
        button("Add preset feed", addPresetDialog, { kind: "primary", name: "bx-plus" }),
        button("Add custom URL feed", () => openFeedDialog(null), { name: "bx-link" }),
      ),
      sources.length === 0
        ? empty("No feeds configured", "Add a built-in preset (HetrixTools, UptimeRobot, Better Stack, Bitwire) or a custom HTTPS feed.")
        : table(
            [
              { title: "Name", mono: true, cell: (src) => src.name },
              {
                title: "Category",
                cell: (src) => reportFeeds.get(src.name)?.category ?? src.category ?? src.preset ?? "—",
              },
              {
                title: "Last success",
                cell: (src) => {
                  const st = reportFeeds.get(src.name)?.state;
                  return st?.last_success ? ago(st.last_success) : "never";
                },
              },
              {
                title: "Next run",
                cell: (src) => {
                  const st = reportFeeds.get(src.name)?.state;
                  return st?.next_run ? dateTime(st.next_run) : "manual";
                },
              },
              {
                title: "Entries (v4 / v6)",
                cell: (src) => {
                  const st = reportFeeds.get(src.name)?.state;
                  if (!st) return "0";
                  return `${count(st.prefixes_v4)} / ${count(st.prefixes_v6)}`;
                },
              },
              {
                title: "Last change",
                cell: (src) => {
                  const st = reportFeeds.get(src.name)?.state;
                  if (!st?.last_change) return "—";
                  const d = st.last_change_entries ?? 0;
                  return `${d >= 0 ? "+" : "−"}${count(Math.abs(d))} (${ago(st.last_change)})`;
                },
              },
              {
                title: "Status",
                cell: (src) => feedStatusBadge(reportFeeds.get(src.name)?.state),
              },
              {
                title: "",
                cell: (src, idx) => {
                  const st = reportFeeds.get(src.name)?.state;
                  return el(
                    "div.row-actions",
                    button("Update now", async () => {
                      await api.updateFeed(src.name);
                      toast(`Updated ${src.name}`);
                      await load();
                      onChanged();
                    }, { kind: "quiet" }),
                    ...(st?.held
                      ? [
                          button("Apply anyway", async () => {
                            await api.applyHeldFeed(src.name);
                            toast(`Applied held update for ${src.name}`);
                            await load();
                            onChanged();
                          }, { kind: "quiet" }),
                        ]
                      : []),
                    button("History", async () => {
                      const records = await api.feedHistory(src.name);
                      showHistoryDialog(`Run history: ${src.name}`, records);
                    }, { kind: "quiet" }),
                    button("Edit", () => openFeedDialog(src, idx), { kind: "quiet", name: "bx-edit" }),
                    button("Remove", async () => {
                      const next = sources.filter((_, i) => i !== idx);
                      await api.saveFeeds({ fetch_on: view.fetch_on, sources: next });
                      toast(`Removed feed ${src.name}`);
                      await load();
                      onChanged();
                    }, { kind: "quiet", name: "bx-trash" }),
                  );
                },
              },
            ],
            sources,
            { rowKey: (src) => src.name },
          ),
    );
  };

  load();
  return section(
    "Feeds",
    "Scheduled HTTPS IP lists with bogon, protected-address, prefix-length and shrink guards.",
    box,
  );
}

function countriesSection(onChanged) {
  const box = el("div");

  const load = async () => {
    let view;
    try {
      view = await api.countries();
    } catch (err) {
      clear(box).append(notice("bad", "Countries could not be loaded", err.message));
      return;
    }

    const settings = view.settings ?? { provider: "ripe", codes: [], schedule: { every: "24h" } };
    const localReport = (view.nodes ?? []).find((n) => n.local)?.report ?? view.nodes?.[0]?.report;
    const countries = localReport?.countries ?? [];
    const progress = localReport?.progress;
    const used = view.used ?? {};

    const editCountriesDialog = () => {
      let codesList = [...(settings.codes ?? [])];
      let provider = settings.provider ?? "ripe";
      let schedule = settings.schedule ?? { every: "24h" };
      formDialog({
        title: "Configure managed countries",
        fields: [
          field("Default provider", select(provider, [
            ["ripe", "RIPEstat country-resource-list"],
            ["upload", "Operator upload"],
          ], (v) => { provider = v; })),
          field("ISO 3166-1 alpha-2 country codes (one per line or comma-separated)", linesInput(codesList, (v) => {
            codesList = v.flatMap((line) => line.split(",")).map((s) => s.trim().toUpperCase()).filter(Boolean);
          }, { rows: 4 }), "Examples: PL, DE, US, CN"),
          scheduleControls(schedule, (s) => { schedule = s; }),
        ],
        submit: "Save countries",
        onSubmit: async () => {
          const next = codesList.length === 0
            ? null
            : { ...settings, provider, codes: codesList, schedule };
          await api.saveCountries(next);
          toast("Saved country settings");
          await load();
          onChanged();
        },
      });
    };

    const importDatabaseDialog = () => {
      const draft = { format: "csv", layout: "dbip_country_lite", file: null };
      const previewBox = el("div.hint");
      const filePicker = el("input", {
        type: "file",
        accept: ".csv,.gz,.zip,.tar.gz,.tgz",
        onchange: async (e) => {
          [draft.file] = e.target.files;
          if (!draft.file) return;
          try {
            const rep = await api.importCountries(draft.file, {
              format: draft.format,
              layout: draft.layout,
              dry_run: true,
            });
            const sample = (rep.database?.sample ?? []).map((s) => `${s.iso}: ${s.network}`).slice(0, 5);
            previewBox.textContent = `Preview: ${count(rep.countries?.length ?? 0)} countries (${sample.join(", ") || "no rows"})`;
          } catch (err) {
            previewBox.textContent = `Preview failed: ${err.message}`;
          }
        },
      });
      formDialog({
        title: "Import country database (CSV or archive)",
        fields: [
          field("Database format", select(draft.format, [
            ["csv", "CSV (plain, .gz or .zip)"],
            ["archive", "Archive (.tar.gz or .zip of <ISO>.cidr files)"],
          ], (v) => { draft.format = v; })),
          field("CSV layout", select(draft.layout, [
            ["dbip_country_lite", "DB-IP Country Lite (start, end, country)"],
            ["maxmind_geolite2", "MaxMind GeoLite2 Country"],
            ["custom", "Custom columns"],
          ], (v) => { draft.layout = v; })),
          field("File", filePicker),
          previewBox,
        ],
        submit: "Import database",
        onSubmit: async () => {
          if (!draft.file) throw new Error("Choose a database file first.");
          const rep = await api.importCountries(draft.file, {
            format: draft.format,
            layout: draft.layout,
          });
          toast(`Imported ${count(rep.countries?.length ?? 0)} country sets`);
          await load();
          onChanged();
        },
      });
    };

    clear(box).append(
      notice(
        "info",
        "Registered vs. geolocated country prefixes",
        "RIPEstat country allocations list prefixes registered in a country with an RIR, which may be announced or routed elsewhere. Upload a geolocation CSV/archive when physical location matters.",
      ),
      ...(progress && !progress.finished_at
        ? [
            el(
              "p.hint",
              `Updating countries: ${count(progress.done)} / ${count(progress.total)}${progress.current ? ` (fetching ${progress.current})` : ""}`,
            ),
          ]
        : []),
      el(
        "div.table-tools",
        button("Configure countries", editCountriesDialog, { kind: "primary", name: "bx-cog" }),
        button("Update all now", async () => {
          await api.updateCountries();
          toast("Started country update");
          await load();
        }, { name: "bx-refresh" }),
        button("Import CSV / archive…", importDatabaseDialog, { name: "bx-upload" }),
      ),
      countries.length === 0
        ? empty("No country sets managed yet", "Configure ISO country codes or import a country database.")
        : table(
            [
              { title: "ISO", mono: true, cell: (c) => c.iso },
              { title: "Source", cell: (c) => c.provider ?? "unmanaged" },
              { title: "Entries", cell: (c) => count(c.state?.entries ?? 0) },
              {
                title: "Last update",
                cell: (c) => (c.state?.last_success ? ago(c.state.last_success) : "never"),
              },
              {
                title: "Used by",
                cell: (c) => {
                  const u = used[c.iso];
                  const parts = [];
                  if (u?.rules) parts.push("GeoIP rule");
                  if (u?.xdp) parts.push("XDP geoblock");
                  return parts.join(", ") || "—";
                },
              },
              { title: "Status", cell: (c) => feedStatusBadge(c.state) },
              {
                title: "",
                cell: (c) =>
                  el(
                    "div.row-actions",
                    ...(c.state?.held
                      ? [
                          button("Apply anyway", async () => {
                            await api.applyHeldCountry(c.iso);
                            toast(`Applied held update for ${c.iso}`);
                            await load();
                            onChanged();
                          }, { kind: "quiet" }),
                        ]
                      : []),
                    button("History", async () => {
                      const records = await api.countryHistory(c.iso);
                      showHistoryDialog(`Country history: ${c.iso}`, records);
                    }, { kind: "quiet" }),
                  ),
              },
            ],
            countries,
            { rowKey: (c) => c.iso },
          ),
    );
  };

  load();
  return section(
    "Countries",
    "Per-country IP sets from RIPEstat or an uploaded CSV/archive database.",
    box,
  );
}

function asnsSection(onChanged) {
  const box = el("div");

  const load = async () => {
    let view;
    try {
      view = await api.asns();
    } catch (err) {
      clear(box).append(notice("bad", "ASN sets could not be loaded", err.message));
      return;
    }

    const settings = view.settings ?? { provider: "ripe", numbers: [], groups: {} };
    const localReport = (view.nodes ?? []).find((n) => n.local)?.report ?? view.nodes?.[0]?.report;
    const asns = localReport?.asns ?? [];
    const used = view.used ?? {};

    const addAsnDialog = () => {
      const draft = { number: "", group: "" };
      formDialog({
        title: "Add AS by number",
        fields: [
          field("AS number", input("", (v) => { draft.number = v.trim(); }, { required: true, class: "input mono", placeholder: "AS16509 or 16509" })),
          field("Group (optional)", input("", (v) => { draft.group = v.trim(); }, { class: "input mono", placeholder: "hosting" }), "Creates or updates ipsets/asn/group-<name>.cidr."),
        ],
        submit: "Add AS",
        onSubmit: async () => {
          await api.addAsn({ number: draft.number, group: draft.group || null });
          toast(`Added ${draft.number}`);
          await load();
          onChanged();
        },
      });
    };

    const editGroupsDialog = () => {
      let groupLines = Object.entries(settings.groups ?? {}).map(
        ([name, list]) => `${name}=${list.join(",")}`,
      );
      let numbersLines = [...(settings.numbers ?? [])];
      formDialog({
        title: "Edit ASN numbers & groups",
        fields: [
          field("Standalone AS numbers (one per line)", linesInput(numbersLines, (v) => { numbersLines = v; }, { rows: 3 }), "Such as AS16509"),
          field("ASN groups (group=AS1,AS2 per line)", linesInput(groupLines, (v) => { groupLines = v; }, { rows: 4 }), "Such as hosting=AS16509,AS14618,AS24940"),
        ],
        submit: "Save ASN configuration",
        onSubmit: async () => {
          const groups = {};
          for (const line of groupLines) {
            const eq = line.indexOf("=");
            if (eq === -1) continue;
            const gName = line.slice(0, eq).trim();
            const members = line.slice(eq + 1).split(",").map((s) => s.trim()).filter(Boolean);
            if (gName && members.length > 0) groups[gName] = members;
          }
          const next = numbersLines.length === 0 && Object.keys(groups).length === 0
            ? null
            : { ...settings, provider: "ripe", numbers: numbersLines, groups };
          await api.saveAsns(next);
          toast("Saved ASN settings");
          await load();
          onChanged();
        },
      });
    };

    clear(box).append(
      el(
        "div.table-tools",
        button("Add AS", addAsnDialog, { kind: "primary", name: "bx-plus" }),
        button("Edit groups", editGroupsDialog, { name: "bx-cog" }),
        button("Update now", async () => {
          await api.updateAsns();
          toast("Started ASN update");
          await load();
        }, { name: "bx-refresh" }),
      ),
      asns.length === 0
        ? empty("No ASN sets configured", "Add an AS number or group to fetch announced prefixes from RIPEstat.")
        : table(
            [
              { title: "Set", mono: true, cell: (a) => a.name },
              {
                title: "Holder / Members",
                cell: (a) => a.holder || (a.members?.length ? a.members.join(", ") : "—"),
              },
              {
                title: "Prefixes (v4 / v6)",
                cell: (a) => `${count(a.state?.prefixes_v4 ?? 0)} / ${count(a.state?.prefixes_v6 ?? 0)}`,
              },
              {
                title: "Used by",
                cell: (a) => {
                  const u = used[a.name];
                  const parts = [];
                  if (u?.rules) parts.push("WAF rule");
                  if (u?.xdp) parts.push("XDP drop");
                  if (u?.xdp_pass) parts.push("XDP pass");
                  return parts.join(", ") || "—";
                },
              },
              { title: "Status", cell: (a) => feedStatusBadge(a.state) },
              {
                title: "",
                cell: (a) =>
                  el(
                    "div.row-actions",
                    ...(a.state?.held
                      ? [
                          button("Apply anyway", async () => {
                            await api.applyHeldAsn(a.name);
                            toast(`Applied held update for ${a.name}`);
                            await load();
                            onChanged();
                          }, { kind: "quiet" }),
                        ]
                      : []),
                    button("History", async () => {
                      const records = await api.asnHistory(a.name);
                      showHistoryDialog(`ASN history: ${a.name}`, records);
                    }, { kind: "quiet" }),
                  ),
              },
            ],
            asns,
            { rowKey: (a) => a.name },
          ),
    );
  };

  load();
  return section(
    "Autonomous Systems (ASN)",
    "Announced prefixes per AS and ASN group from RIPEstat, for WAF rules and XDP drop/pass lists.",
    box,
  );
}

function feedDetails(set) {
  const figures = set.feed_state;
  if (!figures) return null;
  const { bogons, protected: kept, too_broad: broad } = figures.removed;
  const parts = [`${count(figures.entries)} entries`];
  parts.push(bogons + kept + broad === 0
    ? "guards removed nothing"
    : `guards removed ${count(bogons)} non-global, ${count(kept)} protected, ${count(broad)} too broad`);
  if (figures.last_change) {
    const delta = figures.last_change_entries;
    parts.push(`${delta >= 0 ? "+" : "−"}${count(Math.abs(delta))} ${ago(figures.last_change)}`);
  }
  return el("div.hint", parts.join(" · "));
}

function setName(set) {
  if (!set.feed) return el("strong", set.name);
  return el(
    "div",
    el("strong", set.name),
    el("span.hint", set.feed === "countries" || set.feed === "asns" ? " from RIPEstat" : ` from feed ${set.feed}`),
    !set.in_l7 && el("span.hint", " · XDP only while XDP enforces it"),
    feedDetails(set),
  );
}

function uploadSection(refresh) {
  const draft = { category: "geoip", file: null, xdp: false };
  const picker = el("input", {
    type: "file",
    accept: ".cidr,.txt",
    onchange: (event) => {
      [draft.file] = event.target.files;
    },
  });
  const xdpToggle = el("div", toggle(false, (value) => { draft.xdp = value; }, "Also block at L3 with XDP"));

  return section(
    "Upload a list",
    "One IP, subnet or range (a.b.c.d-e.f.g.h) per line. Lines starting with # or ; are ignored. Uploading a name that exists replaces it.",
    el(
      "div.field-grid",
      field("File", picker),
      field("Kind of list", select("geoip", CATEGORIES.map(([value, label]) => [value, label]), (value) => {
        draft.category = value;
        const noXdp = value === "uptime" || value === "proxies";
        xdpToggle.hidden = noXdp;
        if (noXdp) draft.xdp = false;
      })),
    ),
    xdpToggle,
    button("Upload list", async () => {
      if (!draft.file) {
        toast("Choose a .cidr or .txt file first.", "bad");
        return;
      }
      const sets = await api.uploadIpSet(draft.category, draft.file.name, draft.file, draft.xdp);
      const uploaded = sets.find((set) => set.category === draft.category && set.file === draft.file.name);
      if (draft.xdp && uploaded?.preset_enabled === false) {
        const preset = PRESET_SWITCHES[draft.category][1];
        toast(`Uploaded ${draft.file.name}. It goes to XDP once ${preset} is on under L3/L4 firewall`, "warn");
      } else {
        toast(`Uploaded ${draft.file.name}`);
      }
      picker.value = "";
      draft.file = null;
      refresh(sets);
    }, { kind: "primary", name: "bx-upload" }),
  );
}

export async function render(root) {
  const lists = el("div");

  function draw(sets) {
    clear(lists);
    for (const [category, label, hint] of CATEGORIES) {
      const inCategory = sets.filter((set) => set.category === category);
      lists.append(
        section(
          label,
          hint,
          inCategory.length === 0
            ? empty(`No ${label.toLowerCase()} loaded`)
            : table(
                [
                  { title: "Set", cell: setName },
                  { title: "IPv4 subnets", cell: (set) => count(set.ipv4_prefixes) },
                  { title: "IPv6 subnets", cell: (set) => count(set.ipv6_prefixes) },
                  {
                    title: "Skipped lines",
                    cell: (set) => (set.invalid_lines > 0 ? count(set.invalid_lines) : "None"),
                  },
                  {
                    title: "Block at L3",
                    cell: (set) =>
                      set.xdp === null
                        ? "Not applicable"
                        : toggle(set.xdp, async (enabled) => {
                            try {
                              draw(await api.setIpSetXdp(set.category, set.file, enabled));
                              const preset = PRESET_SWITCHES[set.category]?.[1];
                              if (enabled && set.preset_enabled === false) {
                                toast(`${set.name} goes to XDP once ${preset} is on under L3/L4 firewall`, "warn");
                              } else {
                                toast(enabled ? `${set.name} goes to XDP` : `${set.name} stays at L7`);
                              }
                            } catch (err) {
                              toast(err.message, "bad");
                            }
                          }, `Block ${set.name} at L3`, null, { hideLabel: true }),
                  },
                  ...(category === "asn" ? [{
                    title: "Let through at L3",
                    cell: (set) => toggle(Boolean(set.xdp_pass), async (enabled) => {
                      try {
                        draw(await api.setIpSetXdp(set.category, set.file, enabled, true));
                        toast(enabled ? `${set.name} passes XDP, even through a geoblock` : `${set.name} no longer passes XDP`);
                      } catch (err) {
                        toast(err.message, "bad");
                      }
                    }, `Let ${set.name} through at L3`, null, { hideLabel: true }),
                  }] : []),
                  {
                    title: "",
                    cell: (set) => set.feed ? "" :
                      button("", async () => {
                        const sure = await confirmDialog({
                          title: `Delete ${set.name}?`,
                          body: "Rules naming this set stop matching, on every node.",
                          action: "Delete set",
                        });
                        if (!sure) return;
                        draw(await api.deleteIpSet(set.category, set.file));
                        toast(`Deleted ${set.name}`);
                      }, { name: "bx-trash", title: `Delete ${set.name}`, kind: "quiet" }),
                  },
                ],
                inCategory,
                { rowKey: (set) => set.name },
              ),
        ),
      );
    }
  }

  const refreshSets = async () => {
    try {
      draw(await api.ipSets());
    } catch (err) {
      lists.replaceChildren(notice("bad", "IP sets could not be loaded", err.message));
    }
  };

  root.append(
    header("IP Sets & Feeds", "Subnet lists, scheduled feeds, country allocations and AS networks."),
    feedsSection(refreshSets),
    countriesSection(refreshSets),
    asnsSection(refreshSets),
    uploadSection(draw),
    lists,
  );

  await refreshSets();
  return null;
}
