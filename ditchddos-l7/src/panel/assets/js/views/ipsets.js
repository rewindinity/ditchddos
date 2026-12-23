import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { ago, count, dateTime } from "../format.js";
import { PRESET_SWITCHES } from "../presets.js";
import {
  button,
  confirmDialog,
  empty,
  field,
  fold,
  formDialog,
  header,
  input,
  linesInput,
  notice,
  searchInput,
  section,
  select,
  statusDot,
  textarea,
  table,
  tabs,
  toast,
  toggle,
} from "../ui.js";
import { COUNTRY_CODES, countryChips, countryLabel, isCountryCode } from "../countries.js";
import { agentsTab } from "./agents.js";
import { t, tn } from "../i18n.js";
import { nodeName } from "../nodes.js";

const CATEGORIES = [
  ["geoip", t("Countries"), t("Named after the country code, such as PL.cidr.")],
  ["malicious", t("Bad networks and your IP sets"), t("Threat feeds such as Spamhaus DROP, and lists of your own that any domain's WAF rules can name.")],
  ["bots", t("Known bots"), t("Networks search engines crawl from, which tell a real Googlebot from one that only claims to be.")],
  ["uptime", t("Uptime monitors"), t("Addresses of the monitors you use.")],
  ["proxies", t("Trusted proxies"), t("Load balancers and CDNs that listeners.trusted_proxies may name.")],
  ["asn", t("Networks by AS"), t("AS16509.cidr for one AS, group-hosting.cidr for a group. WAF rules name them AS16509 or group:hosting.")],
];

const INTERVALS = [
  ["manual", t("Manual")],
  ["1h", t("Every hour")],
  ["6h", t("Every 6 hours")],
  ["12h", t("Every 12 hours")],
  ["24h", t("Every 24 hours")],
  ["7d", t("Every 7 days")],
  ["cron", t("Custom cron")],
];
const POLL_MS = 2000;
// A node fetches nothing in its first minute, so a job may take that long to show up.
const JOB_START_MS = 70_000;
const LISTED = 20;
// What RIPEstat takes for one country on average.
const SECONDS_PER_COUNTRY = 2;

const TRIGGERS = {
  schedule: t("Scheduled"),
  retry: t("Retry"),
  manual: t("By hand"),
  apply_held: t("Applied anyway"),
  upload: t("Upload"),
};
const OUTCOMES = {
  updated: t("Updated"),
  unchanged: t("Unchanged"),
  not_modified: t("Not modified"),
  held: t("Held"),
  rejected: t("Rejected"),
  failed: t("Failed"),
};
const outcomeName = (outcome) => OUTCOMES[outcome] ?? outcome;

// Like el(), skips false, null and undefined, which native replaceChildren would print.
function fill(node, ...children) {
  node.replaceChildren(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
}

// The preview comes from the node's own cron parser, so it shows exactly when the feed will run.
export function scheduleControls(initial, onChange, of = "feed") {
  let choice = "manual";
  let cron = "15 */6 * * *";
  let zone = "utc";
  if (initial?.every) choice = initial.every;
  else if (initial?.cron) {
    choice = "cron";
    cron = initial.cron;
    zone = initial.timezone === "local" ? "local" : "utc";
  }
  const options = INTERVALS.some(([value]) => value === choice)
    ? INTERVALS
    : [...INTERVALS.slice(0, -1), [choice, t("Every {choice}", { choice })], INTERVALS.at(-1)];

  const preview = el("p.hint", { "aria-live": "polite" });
  const cronRow = el(
    "div.field-grid",
    field(t("Cron expression"), input(cron, (value) => {
      cron = value;
      changed();
    }, { class: "input mono", placeholder: "15 */6 * * *" }), t("Minute, hour, day of month, month, day of week.")),
    field(t("Time zone"), select(zone, [["utc", "UTC"], ["local", t("The node's local time")]], (value) => {
      zone = value;
      changed();
    })),
  );
  let timer = null;
  let asked = 0;
  // The default shown for a missing schedule is not written back until it is changed.
  let touched = false;

  const current = () => {
    if (choice === "manual") return "manual";
    if (choice !== "cron") return { every: choice };
    return zone === "local" ? { cron: cron.trim(), timezone: "local" } : { cron: cron.trim() };
  };

  function changed() {
    const schedule = current();
    if (touched) onChange(schedule);
    touched = true;
    cronRow.hidden = choice !== "cron";
    clearTimeout(timer);
    if (schedule === "manual") {
      preview.textContent = t("Runs only when updated by hand.");
      return;
    }
    timer = setTimeout(async () => {
      asked += 1;
      const mine = asked;
      try {
        const { runs } = await api.schedulePreview(schedule, of);
        if (mine !== asked) return;
        preview.textContent = t("Next runs, in your time: {runs}", { runs: runs.map((at) => dateTime(at)).join(" · ") });
      } catch (err) {
        if (mine === asked) preview.textContent = err.message;
      }
    }, 250);
  }

  const node = el(
    "div",
    field(t("Schedule"), select(choice, options, (value) => {
      choice = value;
      changed();
    })),
    cronRow,
    preview,
  );
  changed();
  return node;
}

export function historyDialog(title, records) {
  formDialog({
    title,
    fields: [
      records.length === 0
        ? empty(t("No runs recorded yet"))
        : table(
            [
              { title: t("When"), cell: (run) => dateTime(run.started_at) },
              { title: t("Trigger"), cell: (run) => TRIGGERS[run.trigger] ?? run.trigger },
              { title: t("Outcome"), cell: (run) => outcomeName(run.outcome) },
              { title: t("Entries"), cell: (run) => `${count(run.entries_before)} → ${count(run.entries_after)}` },
              { title: t("Took"), cell: (run) => `${(run.duration_ms / 1000).toFixed(1)} s` },
              { title: t("Detail"), cell: (run) => run.error ?? removedLine(run.removed) },
            ],
            records,
          ),
    ],
    submit: t("Close"),
    onSubmit: async () => {},
  });
}

function removedLine(removed) {
  if (!removed) return "";
  const { bogons, protected: kept, too_broad: broad } = removed;
  return bogons + kept + broad === 0
    ? ""
    : t("Guards removed {bogons} non-global, {kept} protected, {broad} too broad", { bogons: count(bogons), kept: count(kept), broad: count(broad) });
}

const FEED_STATUS = {
  ok: ["good", t("OK")],
  failed: ["bad", t("Failed")],
  held: ["warn", t("Held for review")],
  stale: ["warn", t("Stale")],
  pending: ["idle", t("Not fetched yet")],
};

export function statusCell(status, state, running) {
  if (running) return statusDot("idle", t("Running"));
  const [kind, label] = FEED_STATUS[status] ?? FEED_STATUS.pending;
  const detail = status === "held" ? state?.held?.reason : state?.last_error;
  return el("div", statusDot(kind, label), detail && el("div.hint", detail));
}

// Countries and ASN sets carry no schedule of their own, so they are never called stale here.
function sourceStatus(state) {
  if (state?.held) return "held";
  if (state?.consecutive_failures > 0) return "failed";
  return state?.last_success ? "ok" : "pending";
}

function changeLine(state) {
  if (!state?.last_change) return t("None yet");
  const delta = state.last_change_entries ?? 0;
  return `${delta >= 0 ? "+" : "−"}${count(Math.abs(delta))}, ${ago(state.last_change)}`;
}

// A view per node; this node's when it fetches, else the first that answered.
export function pickReport(nodes) {
  return (nodes ?? []).find((node) => node.local && node.report?.fetches_here)?.report
    ?? (nodes ?? []).find((node) => node.report?.fetches_here)?.report
    ?? (nodes ?? []).find((node) => node.report)?.report;
}

function nodeErrors(nodes) {
  const failed = (nodes ?? []).filter((node) => node.error);
  return failed.length === 0
    ? null
    : notice("warn", t("Some nodes did not answer"), failed.map((node) => `${nodeName(node.node)}: ${node.error}`).join("; "));
}

const FEED_CATEGORIES = [
  ["malicious", t("Bad networks")],
  ["bots", t("Known bots")],
  ["uptime", t("Uptime monitors")],
  ["proxies", t("Trusted proxies")],
  ["geoip", t("Countries")],
];
const FEED_FORMATS = [
  ["plain", t("One address, prefix or range per line")],
  ["columns", t("The first address on each line, also from CSV tables")],
  ["json", t("JSON, such as a search engine's crawler list")],
  ["csv", t("A country CSV database")],
  ["archive", t("A .tar.gz or .zip of country files")],
];

function feedDialog(view, existing, save) {
  const draft = existing
    ? structuredClone(existing)
    : { name: "", category: "malicious", url: "", format: "plain", schedule: { every: "12h" } };
  const xdpOnly = () => Array.isArray(draft.layers) && draft.layers.length === 1 && draft.layers[0] === "xdp";
  const preset = draft.preset ? view.presets.find((entry) => entry.name === draft.preset) : null;
  const fields = preset
    ? [el("p", t("Preset {name}: {url}", { name: preset.name, url: preset.url }))]
    : [
        field(t("Name"), input(draft.name, (value) => { draft.name = value.trim(); }, {
          required: true,
          class: "input mono",
          placeholder: "my-blocklist",
          readonly: Boolean(existing),
        }), t("Also the file name, under the category's folder.")),
        field(t("Kind of list"), select(draft.category ?? "malicious", FEED_CATEGORIES, (value) => { draft.category = value; })),
        field("URL", input(draft.url ?? "", (value) => { draft.url = value.trim(); }, {
          required: true,
          class: "input mono",
          placeholder: "https://example.com/list.txt",
        }), t("HTTPS only.")),
        field(t("Format"), select(draft.format ?? "plain", FEED_FORMATS, (value) => { draft.format = value; }), t("A country database needs the Countries kind.")),
      ];
  formDialog({
    title: existing ? t("Edit {name}", { name: existing.name }) : t("Add a feed from a URL"),
    fields: [
      ...fields,
      scheduleControls(draft.schedule ?? (preset ? { every: preset.every } : null), (schedule) => { draft.schedule = schedule; }),
      field(
        t("Refuse a result with fewer entries than"),
        el("input.input.input-number", {
          type: "number",
          min: 0,
          value: draft.min_entries ?? "",
          placeholder: preset ? String(preset.min_entries) : "1",
          oninput: (event) => {
            if (event.target.value === "") delete draft.min_entries;
            else draft.min_entries = Number(event.target.value);
          },
        }),
      ),
      toggle(xdpOnly(), (on) => {
        if (on) draft.layers = ["xdp"];
        else delete draft.layers;
      }, t("Keep it in XDP only"), t("For large drop lists: L7 leaves it out while XDP enforces it, and loads it again within a second when XDP stops.")),
    ],
    submit: existing ? t("Save feed") : t("Add feed"),
    onSubmit: async () => {
      if (preset && draft.schedule?.every === preset.every) delete draft.schedule;
      await save(draft);
      toast(t("Saved {name}", { name: draft.name }));
    },
  });
}

const PRESET_CAUTIONS = {
  vpn: t("Inexact: built by a third party from the networks VPN providers hold, it misses some and lists addresses that changed hands. Better for a challenge than a ban."),
  datacenter: t("Inexact: built by a third party from hosting networks, it also holds crawlers, monitors, company proxies and cloud APIs. Better for a challenge or an API rule than a ban."),
};

function presetGallery(view, add) {
  const configured = new Set(view.sources.map((source) => source.preset ?? source.name));
  return el(
    "div.preset-gallery",
    view.presets.map((preset) => {
      const host = (() => {
        try {
          return new URL(preset.url).host;
        } catch {
          return preset.url;
        }
      })();
      return el(
        "div.preset-card",
        el("strong", preset.name),
        el("p.hint", t("{kind}, {schedule}, from {host}", {
          kind: FEED_CATEGORIES.find(([value]) => value === preset.category)?.[1] ?? preset.category,
          schedule: INTERVALS.find(([value]) => value === preset.every)?.[1] ?? t("Every {choice}", { choice: preset.every }),
          host,
        })),
        preset.caution && el("p.hint", PRESET_CAUTIONS[preset.caution]),
        configured.has(preset.name)
          ? statusDot("good", t("Added"))
          : button(t("Add"), () => add(preset), { name: "bx-plus" }),
      );
    }),
  );
}

function feedsSection(onChanged) {
  const box = el("div");
  let view = null;

  async function save(sources) {
    view = await api.saveFeeds({ sources });
    draw();
    onChanged();
  }

  function draw() {
    const report = pickReport(view.nodes);
    const states = new Map((report?.feeds ?? []).map((feed) => [feed.name, feed]));
    const sources = view.sources;
    const replace = (index, source) => save(sources.map((entry, at) => (at === index ? source : entry)));
    fill(box, 
      nodeErrors(view.nodes),
      report && !report.fetches_here && notice("info", t("This node fetches no feeds"), t("The panel fetches them and sends the files to the workers.")),
      el("h3.subhead", t("Presets")),
      presetGallery(view, (preset) => save([...sources, { name: preset.name, preset: preset.name }])
        .then(() => toast(t("Added {name}; it is fetched shortly", { name: preset.name })))),
      el(
        "div.table-tools",
        el("h3.subhead", t("Sources")),
        el("div.table-tools-end", button(t("Add a feed from a URL"), () => feedDialog(view, null, (draft) => save([...sources, draft])), { name: "bx-link" })),
      ),
      sources.length === 0
        ? empty(t("No feeds yet"), t("Add a preset above or a list of your own."))
        : table(
            [
              {
                title: t("Name"),
                cell: (source) => el("div", el("strong", source.name), el("div.hint", states.get(source.name)?.file ?? "")),
              },
              {
                title: t("Kind"),
                cell: (source) => {
                  const category = states.get(source.name)?.category ?? source.category;
                  return FEED_CATEGORIES.find(([value]) => value === category)?.[1] ?? category ?? "";
                },
              },
              { title: t("Last success"), cell: (source) => ago(states.get(source.name)?.state.last_success) },
              {
                title: t("Next run"),
                cell: (source) => {
                  const next = states.get(source.name)?.state.next_run;
                  return next ? dateTime(next) : t("By hand");
                },
              },
              {
                title: t("IPv4 / IPv6"),
                cell: (source) => {
                  const state = states.get(source.name)?.state;
                  return state ? `${count(state.prefixes_v4)} / ${count(state.prefixes_v6)}` : "";
                },
              },
              { title: t("Last change"), cell: (source) => changeLine(states.get(source.name)?.state) },
              {
                title: t("Status"),
                cell: (source) => {
                  const feed = states.get(source.name);
                  return statusCell(feed?.status, feed?.state, feed?.running);
                },
              },
              {
                title: "",
                cell: (source) => {
                  const index = sources.indexOf(source);
                  const feed = states.get(source.name);
                  return el(
                    "div.row-actions",
                    button(t("Update now"), async () => {
                      const nodes = await api.updateFeed(source.name);
                      const failed = nodes.flatMap((node) => [
                        ...(node.error ? [`${nodeName(node.node)}: ${node.error}`] : []),
                        ...(node.result ?? []).filter((run) => run.error).map((run) => `${nodeName(node.node)}: ${run.error}`),
                      ]);
                      if (failed.length > 0) toast(failed.join("; "), "bad");
                      else toast(t("Updated {name}", { name: source.name }));
                      await reload();
                      onChanged();
                    }, { kind: "quiet", name: "bx-refresh" }),
                    feed?.state.held && button(t("Apply anyway"), async () => {
                      await api.applyHeldFeed(source.name);
                      toast(t("Applied the held result of {name}", { name: source.name }));
                      await reload();
                      onChanged();
                    }, { kind: "quiet", name: "bx-check" }),
                    button(t("History"), async () => {
                      historyDialog(t("History of {name}", { name: source.name }), await api.feedHistory(source.name));
                    }, { kind: "quiet", name: "bx-history" }),
                    button(t("Edit"), () => feedDialog(view, source, (draft) => replace(index, draft)), { kind: "quiet", name: "bx-edit" }),
                    button("", async () => {
                      const sure = await confirmDialog({
                        title: t("Remove {name}?", { name: source.name }),
                        body: t("The feed stops updating and its file is removed on every node."),
                        action: t("Remove feed"),
                      });
                      if (!sure) return;
                      await save(sources.filter((_, at) => at !== index));
                      toast(t("Removed {name}", { name: source.name }));
                    }, { kind: "quiet", name: "bx-trash", title: t("Remove {name}", { name: source.name }) }),
                  );
                },
              },
            ],
            sources,
            { rowKey: (source) => source.name },
          ),
    );
  }

  async function reload() {
    try {
      view = await api.feeds();
      draw();
    } catch (err) {
      fill(box, notice("bad", t("Feeds could not be loaded"), err.message));
    }
  }

  reload();
  return {
    node: section(t("Feeds from URLs"), t("Lists downloaded on a schedule, through guards that drop non-global, protected and overly broad entries and hold a result that shrank too much. Only these refresh on their own; uploaded lists change when you upload them again."), box),
    stop: () => {},
  };
}

// A table that may hold every country: long ones start cut short, under a search that stays in place
// while the rows are redrawn.
function longList(placeholder, text, draw) {
  let rows = [];
  let wanted = "";
  let whole = false;
  const search = searchInput("", (value) => {
    wanted = value.trim().toLowerCase();
    redraw();
  }, placeholder);
  const list = el("div");
  function redraw() {
    search.hidden = rows.length <= LISTED;
    const found = search.hidden ? rows : rows.filter((row) => text(row).toLowerCase().includes(wanted));
    const cut = !whole && !wanted && found.length > LISTED;
    list.replaceChildren(
      found.length === 0 && rows.length > 0 ? el("p.hint", t("Nothing matches")) : draw(cut ? found.slice(0, LISTED) : found),
      cut ? button(t("Show all {n}", { n: count(found.length) }), () => {
        whole = true;
        redraw();
      }, { kind: "quiet" }) : "",
    );
  }
  return {
    node: el("div.long-list", search, list),
    update(next) {
      rows = next;
      redraw();
    },
  };
}

// Polls only while a job runs, so an idle page sends nothing.
function poller(load, running) {
  let timer = null;
  let stopped = false;
  return {
    async run() {
      clearTimeout(timer);
      const view = await load();
      if (!stopped && view && running(view)) timer = setTimeout(() => this.run(), POLL_MS);
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
    },
  };
}

const jobRunning = (report) => Boolean(report?.running || (report?.progress && !report.progress.finished_at));

function progressLine(report, noun) {
  const progress = report?.progress;
  if (!progress) return null;
  if (!progress.finished_at) {
    return el(
      "div.job-progress",
      el("progress", { max: Math.max(progress.total, 1), value: progress.done }),
      el("span.hint", t("{done} of {items}", { done: count(progress.done), items: noun(progress.total) }), progress.current ? t(", now {current}", { current: progress.current }) : ""),
    );
  }
  const failed = progress.results.filter((result) => result.outcome === "failed" || result.outcome === "rejected");
  return el(
    "p.hint",
    t("Last run {ago}: {items}", { ago: ago(progress.finished_at), items: noun(progress.results.length) }),
    failed.length > 0 ? t(", {failed} failed ({names})", { failed: count(failed.length), names: failed.map((result) => result.iso ?? result.name).join(", ") }) : "",
    ".",
  );
}

function lastResult(report, key, name) {
  const result = report?.progress?.results?.find((entry) => entry[key] === name);
  if (!result) return "";
  return result.error ? `${outcomeName(result.outcome)}: ${result.error}` : outcomeName(result.outcome);
}

function countriesDialog(settings, feedNames, save) {
  const draft = structuredClone(settings ?? { provider: "ripe", codes: [] });
  let overrides = Object.entries(draft.overrides ?? {}).map(([iso, provider]) => `${iso}=${provider}`);
  const providers = [["ripe", t("RIPEstat")], ["upload", t("Uploaded by you")], ...feedNames.map((name) => [name, t("Feed {name}", { name })])];
  formDialog({
    title: t("Countries"),
    fields: [
      field(t("Countries"), countryChips(draft.codes ?? [], (codes) => { draft.codes = codes; }),
        t("Type a country's name, in the panel's language or in English, or its two-letter code. With RIPEstat as the source, a newly added country is fetched right after saving.")),
      field(t("Source"), select(draft.provider ?? "ripe", providers, (value) => { draft.provider = value; })),
      field(t("Other sources for some countries"), linesInput(overrides, (lines) => { overrides = lines; }, { class: "input mono", rows: 2, placeholder: "PL=upload" }), t("One per line: code=source.")),
      scheduleControls(draft.schedule ?? { every: "24h" }, (schedule) => { draft.schedule = schedule; }, "ripestat"),
    ],
    submit: t("Save countries"),
    onSubmit: async () => {
      draft.overrides = {};
      for (const line of overrides) {
        const [iso, provider] = line.split("=").map((part) => part.trim());
        if (!iso || !provider) throw new Error(t("\"{line}\" is not code=source.", { line }));
        draft.overrides[iso.toUpperCase()] = provider;
      }
      await save(draft.codes.length === 0 && Object.keys(draft.overrides).length === 0 ? null : draft);
      toast(t("Saved the countries"));
    },
  });
}

const LAYOUTS = [
  ["dbip_country_lite", t("DB-IP Country Lite: start, end, country")],
  ["maxmind_geolite2", t("MaxMind GeoLite2 Country, the vendor's zip")],
  ["custom", t("My own columns")],
];

function importDialog(onImported) {
  const options = { format: "csv", layout: "dbip_country_lite", network: "", start: "1", end: "2", country: "3", header: false, only: "" };
  let file = null;
  const previewBox = el("div.import-preview");
  const customBox = el("div");

  const query = (dryRun) => {
    const params = { format: options.format };
    if (options.format === "csv") {
      params.layout = options.layout;
      if (options.layout === "custom") {
        for (const key of ["network", "start", "end", "country"]) if (options[key]) params[key] = options[key];
        if (options.header) params.header = "true";
      }
    }
    if (options.only.trim()) params.only = options.only.replace(/\s+/g, "");
    if (dryRun) params.dry_run = "true";
    return params;
  };

  async function preview() {
    if (!file) {
      fill(previewBox, el("p.hint", t("Choose a file to see what it holds.")));
      return;
    }
    fill(previewBox, el("p.hint", t("Reading…")));
    try {
      const report = await api.importCountries(query(true), file);
      const { database } = report;
      const rows = database.sample ?? [];
      const width = Math.max(0, ...rows.map((row) => row.length));
      fill(previewBox, 
        el(
          "p.hint",
          tn(database.rows, "{n} row", "{n} rows"),
          ", ",
          tn(report.countries.length, "{n} country", "{n} countries"),
          database.invalid_rows ? t(", unreadable rows: {rows}", { rows: count(database.invalid_rows) }) : "",
          database.invalid_rows && database.first_invalid ? t(" such as \"{row}\"", { row: database.first_invalid }) : "",
          database.unknown_country ? t(", with an unknown country: {rows}", { rows: count(database.unknown_country) }) : "",
          ".",
        ),
        rows.length > 0 && table(
          Array.from({ length: width }, (_, column) => ({ title: t("Column {number}", { number: column + 1 }), mono: true, cell: (row) => row[column] ?? "" })),
          rows,
        ),
        report.skipped.length > 0 && el("p.hint", t("Left alone, since another source fills them: {countries}.", { countries: report.skipped.map((entry) => `${entry.iso} (${entry.written_by})`).join(", ") })),
      );
    } catch (err) {
      fill(previewBox, el("p.form-error", err.message));
    }
  }

  const column = (key, label) => field(label, el("input.input.input-number", {
    type: "number",
    min: 1,
    value: options[key],
    oninput: (event) => {
      options[key] = event.target.value;
      preview();
    },
  }));
  const drawCustom = () => {
    customBox.hidden = options.format !== "csv" || options.layout !== "custom";
    customBox.replaceChildren(
      el("p.hint", t("Columns count from 1. Name the network column, or the start and end columns.")),
      el("div.field-grid", column("network", t("Network")), column("start", t("Range start")), column("end", t("Range end")), column("country", t("Country"))),
      toggle(options.header, (on) => {
        options.header = on;
        preview();
      }, t("The first line is a header")),
    );
  };
  drawCustom();

  formDialog({
    title: t("Import a country database"),
    intro: t("Each country it holds becomes its set, except those another source fills."),
    fields: [
      field(t("File"), el("input", {
        type: "file",
        accept: ".csv,.gz,.zip,.tar.gz,.tgz",
        onchange: (event) => {
          [file] = event.target.files;
          preview();
        },
      })),
      field(t("Kind of file"), select(options.format, [["csv", t("CSV, plain, gzipped or zipped")], ["archive", t("Archive of <code>.cidr files")]], (value) => {
        options.format = value;
        drawCustom();
        preview();
      })),
      field(t("CSV layout"), select(options.layout, LAYOUTS, (value) => {
        options.layout = value;
        drawCustom();
        preview();
      })),
      customBox,
      field(t("Only these countries"), input("", (value) => { options.only = value; }, { class: "input mono", placeholder: t("Every country in the file") })),
      previewBox,
    ],
    submit: t("Import"),
    onSubmit: async () => {
      if (!file) throw new Error(t("Choose a file first."));
      const report = await api.importCountries(query(false), file);
      const updated = report.countries.filter((country) => country.outcome === "updated").length;
      toast(t("Imported {countries}, changed: {changed}", { countries: tn(report.countries.length, "{n} country", "{n} countries"), changed: count(updated) }));
      onImported();
    },
  });
  preview();
}

// `settings` with every country nobody fills yet, from RIPEstat. A list the operator uploaded or
// another feed writes stays theirs.
function withEveryCountry(settings, countries, feedNames) {
  const draft = structuredClone(settings ?? { provider: "ripe", codes: [] });
  const taken = new Set([...draft.codes, ...countries.filter((country) => country.provider || country.file).map((country) => country.iso), ...feedNames].map((code) => code.toUpperCase()));
  const added = COUNTRY_CODES.filter((code) => !taken.has(code));
  draft.codes = [...draft.codes, ...added];
  if (draft.provider !== "ripe") {
    draft.overrides = { ...draft.overrides, ...Object.fromEntries(added.map((code) => [code, "ripe"])) };
  }
  return { draft, added };
}

function countriesSection(onChanged) {
  const box = el("div");
  let startsBy = 0;
  let ran = false;
  const watcher = poller(async () => {
    try {
      const [view, feeds] = await Promise.all([api.countries(), api.feeds().catch(() => null)]);
      draw(view, feeds);
      return view;
    } catch (err) {
      fill(box, notice("bad", t("Countries could not be loaded"), err.message));
      return null;
    }
  }, (view) => {
    const running = jobRunning(pickReport(view.nodes));
    if (running) startsBy = 0;
    // The table of sets below is another request, so it follows once the job is done.
    if (ran && !running) onChanged();
    ran = running;
    return running || Date.now() < startsBy;
  });
  let countryTable = () => "";
  const long = longList(t("Find a country by name or code"), (country) => countryLabel(country.iso), (rows) => countryTable(rows));
  const listed = el("section.panel", { hidden: true }, long.node);

  function draw(view, feeds) {
    const report = pickReport(view.nodes);
    const countries = report?.countries ?? [];
    const used = view.used ?? {};
    const databaseFeeds = (feeds?.sources ?? [])
      .filter((source) => ["csv", "archive"].includes(source.format))
      .map((source) => source.name);
    const save = async (settings) => {
      await api.saveCountries(settings);
      startsBy = Date.now() + JOB_START_MS;
      await watcher.run();
      onChanged();
    };
    const all = withEveryCountry(view.settings, countries, (feeds?.sources ?? []).map((source) => source.name));
    const addAll = async () => {
      const sure = await confirmDialog({
        title: t("Add all countries?"),
        body: t("This adds every country missing here ({n}) and leaves the ones you have as they are. The server downloads their lists from RIPEstat one after another, which takes about {minutes} min. You can close this page meanwhile.", { n: count(all.added.length), minutes: Math.max(1, Math.ceil((all.added.length * SECONDS_PER_COUNTRY) / 60)) }),
        action: t("Add all countries"),
        danger: false,
        cancel: t("Cancel"),
      });
      if (!sure) return;
      await save(all.draft);
      // Only a schedule fetches new countries by itself.
      if (all.draft.schedule === "manual") {
        await api.updateCountries(all.added);
        await watcher.run();
      }
      toast(t("Saved the countries"));
    };
    const addAllButton = (kind) => button(t("Add all countries"), addAll, { kind, name: "bx-globe" });
    fill(box, 
      nodeErrors(view.nodes),
      notice(
        "info",
        t("Registered, not geolocated"),
        t("RIPEstat lists the addresses the registries assigned to a country, which includes space that is unannounced or used abroad. Import a geolocation database where it matters where an address is actually used."),
      ),
      el(
        "div.table-tools",
        progressLine(report, (n) => tn(n, "{n} country", "{n} countries")),
        el(
          "div.table-tools-end",
          countries.length > 0 && all.added.length > 0 && addAllButton("primary"),
          button(t("Choose countries"), () => countriesDialog(view.settings, databaseFeeds, save), { name: "bx-cog" }),
          button(t("Update all"), async () => {
            await api.updateCountries();
            toast(t("Updating every country from RIPEstat"));
            await watcher.run();
          }, { name: "bx-refresh" }),
          button(t("Import a database"), () => importDialog(() => {
            watcher.run();
            onChanged();
          }), { name: "bx-upload" }),
        ),
      ),
      countries.length === 0
        && empty(t("No countries yet"), t("Without these lists the traffic map cannot tell where an address is from, and country rules match nothing. Add all countries, or only the ones you need."), addAllButton("primary")),
    );
    listed.hidden = countries.length === 0;
    countryTable = (rows) => table(
      [
        { title: t("Country"), cell: (country) => countryLabel(country.iso) },
        {
          title: t("Source"),
          cell: (country) => ({ ripe: t("RIPEstat"), upload: t("Uploaded") })[country.provider] ?? (country.provider ? t("Feed {provider}", { provider: country.provider }) : t("Uploaded")),
        },
        { title: t("IPv4 / IPv6"), cell: (country) => `${count(country.state.prefixes_v4)} / ${count(country.state.prefixes_v6)}` },
        { title: t("Last update"), cell: (country) => ago(country.state.last_success) },
        { title: t("Last run"), cell: (country) => lastResult(report, "iso", country.iso) },
        {
          title: t("Used by"),
          cell: (country) => [used[country.iso]?.rules && t("GeoIP rules"), used[country.iso]?.xdp && t("XDP geoblock")].filter(Boolean).join(", ") || t("Nothing"),
        },
        { title: t("Status"), cell: (country) => statusCell(sourceStatus(country.state), country.state) },
        {
          title: "",
          cell: (country) => el(
            "div.row-actions",
            country.provider === "ripe" && button(t("Update"), async () => {
              await api.updateCountries([country.iso]);
              await watcher.run();
            }, { kind: "quiet", name: "bx-refresh" }),
            country.state.held && button(t("Apply anyway"), async () => {
              await api.applyHeldCountry(country.iso);
              toast(t("Applied the held result of {iso}", { iso: country.iso }));
              await watcher.run();
              onChanged();
            }, { kind: "quiet", name: "bx-check" }),
            button(t("History"), async () => {
              historyDialog(t("History of {iso}", { iso: country.iso }), await api.countryHistory(country.iso));
            }, { kind: "quiet", name: "bx-history" }),
          ),
        },
      ],
      rows,
      { rowKey: (country) => country.iso },
    );
    long.update(countries);
  }

  watcher.run();
  return {
    node: el("div.panel-stack", section(t("Countries"), t("One set per country, from RIPEstat or a database of your own."), box), listed),
    stop: () => watcher.stop(),
  };
}

function addAsnDialog(onAdded) {
  const draft = { number: "", group: "" };
  formDialog({
    title: t("Add an AS"),
    intro: t("What it announces in BGP is fetched from RIPEstat into its own set."),
    fields: [
      field(t("AS number"), input("", (value) => { draft.number = value.trim(); }, { required: true, class: "input mono", placeholder: "AS16509" })),
      field(t("Group"), input("", (value) => { draft.group = value.trim(); }, { class: "input mono", placeholder: t("None, or a name such as hosting") }), t("A group is created when it does not exist.")),
    ],
    submit: t("Add AS"),
    onSubmit: async () => {
      const view = await api.addAsn(draft.number, draft.group || null);
      toast(t("Added {number}; it is being fetched", { number: draft.number }));
      onAdded(view);
    },
  });
}

// `numbers` and `groups` are left out of the JSON when empty, so they are filled in before any edit.
function asnSettings(settings) {
  const draft = structuredClone(settings ?? { provider: "ripe" });
  draft.numbers ??= [];
  draft.groups ??= {};
  return draft;
}

// Reads AS numbers from typed lists, pasted CSV rows or a copied table: every AS<n> or bare number.
function asnNumbers(text) {
  const found = new Set();
  for (const line of text.split(/\r?\n/)) {
    const cell = line.split("#")[0];
    for (const match of cell.matchAll(/(?:^|[^\w.])(?:as)?(\d{1,10})(?=$|[^\w.])/gi)) {
      const number = Number(match[1]);
      if (number > 0 && number < 2 ** 32) found.add(number);
    }
  }
  return [...found].sort((a, b) => a - b);
}

function asnTotal(draft) {
  const all = new Set(draft.numbers.map((raw) => String(raw).replace(/^as/i, "")));
  for (const members of Object.values(draft.groups)) for (const raw of members) all.add(String(raw).replace(/^as/i, ""));
  return all.size;
}

async function saveAsnDraft(view, draft) {
  const total = asnTotal(draft);
  if (total > view.max_asns) {
    throw new Error(t("That names {count} AS; at most {max} can be fetched.", { count: count(total), max: count(view.max_asns) }));
  }
  const empty = draft.numbers.length === 0 && Object.keys(draft.groups).length === 0 && !draft.schedule;
  await api.saveAsns(empty ? null : draft);
}

const GROUP_NAME = /^[A-Za-z0-9_-]{1,64}$/;

// The schedule would reach new members only at its next run; a group's set is built again after
// any of its members is fetched, so one member is enough when none is new.
async function fetchMembers(view, members) {
  const fetched = new Set((pickReport(view.nodes)?.asns ?? []).filter((asn) => asn.state.last_success).map((asn) => asn.name));
  const fresh = members.filter((name) => !fetched.has(name));
  try {
    await api.updateAsns(fresh.length > 0 ? fresh : members.slice(0, 1));
  } catch (err) {
    toast(t("Saved, but the fetch did not start: {reason}", { reason: err.message }), "warn");
  }
}

function groupDialog(view, name, onSaved) {
  const settings = asnSettings(view.settings);
  const editing = name !== null;
  const draft = { name: name ?? "", members: editing ? settings.groups[name].join("\n") : "" };
  const tally = el("p.hint", { "aria-live": "polite" });
  const recount = () => {
    tally.textContent = tn(asnNumbers(draft.members).length, "{n} AS", "{n} AS");
  };
  recount();
  formDialog({
    title: editing ? t("Edit group:{name}", { name }) : t("New group"),
    intro: t("WAF rules and the XDP AS preset name a group as group:<name>. Each member is also fetched as its own set."),
    fields: [
      field(t("Name"), input(draft.name, (value) => { draft.name = value.trim(); }, { required: true, class: "input mono", placeholder: "hosting" })),
      field(t("AS numbers"), textarea(draft.members, (value) => { draft.members = value; recount(); }, {
        class: "input mono",
        rows: 8,
        placeholder: "AS16509\nAS14061, AS24940",
      }), t("Any separators: one per line, comma lists, or rows pasted from a CSV file.")),
      tally,
    ],
    submit: t("Save"),
    onSubmit: async () => {
      if (!GROUP_NAME.test(draft.name)) throw new Error(t("A group name is letters, digits, - and _."));
      const members = asnNumbers(draft.members);
      if (members.length === 0) throw new Error(t("Name at least one AS."));
      const clash = Object.keys(settings.groups).find((other) => other !== name && other.toLowerCase() === draft.name.toLowerCase());
      if (clash) throw new Error(t("group:{name} exists already.", { name: clash }));
      if (editing) delete settings.groups[name];
      settings.groups[draft.name] = members.map((number) => `AS${number}`);
      await saveAsnDraft(view, settings);
      await fetchMembers(view, settings.groups[draft.name]);
      toast(t("Saved {name}", { name: `group:${draft.name}` }));
      await onSaved();
    },
  });
}

function asnListsDialog(view, onSaved) {
  const settings = asnSettings(view.settings);
  const taken = (name) => Object.keys(settings.groups).some((group) => group.toLowerCase() === name.toLowerCase());
  const lists = view.lists ?? [];
  const draft = { list: lists[0]?.name, name: lists[0]?.name ?? "" };
  const about = el("p.hint", { "aria-live": "polite" });
  const describe = () => {
    const list = lists.find((entry) => entry.name === draft.list);
    about.textContent = list
      ? t("{count} AS from {source}. Fetching them from RIPEstat takes about {minutes} minutes the first time.", {
        count: count(list.numbers.length),
        source: list.source,
        minutes: Math.max(1, Math.ceil((list.numbers.length * 0.6) / 60)),
      })
      : "";
  };
  describe();
  formDialog({
    title: t("Add a group from a list"),
    intro: t("Lists kept by others, bundled with this release. No such list is complete or exact: an AS also serves ordinary customers, and networks change hands, so try a group with a challenge before you ban by it."),
    fields: [
      field(t("Source"), select(draft.list, lists.map((list) => [list.name, list.name]), (value) => {
        draft.list = value;
        draft.name = value;
        describe();
      })),
      about,
      field(t("Name"), input(draft.name, (value) => { draft.name = value.trim(); }, { required: true, class: "input mono" })),
    ],
    submit: t("Add as a group"),
    onSubmit: async () => {
      const list = lists.find((entry) => entry.name === draft.list);
      if (!GROUP_NAME.test(draft.name)) throw new Error(t("A group name is letters, digits, - and _."));
      if (taken(draft.name)) throw new Error(t("group:{name} exists already.", { name: draft.name }));
      settings.groups[draft.name] = list.numbers.map((number) => `AS${number}`);
      await saveAsnDraft(view, settings);
      await fetchMembers(view, settings.groups[draft.name]);
      toast(t("Added group:{name}; its AS are being fetched", { name: draft.name }));
      await onSaved();
    },
  });
}

function asnScheduleDialog(view, onSaved) {
  const settings = asnSettings(view.settings);
  formDialog({
    title: t("When AS sets are fetched"),
    fields: [scheduleControls(settings.schedule ?? { every: "24h" }, (schedule) => { settings.schedule = schedule; }, "ripestat")],
    submit: t("Save"),
    onSubmit: async () => {
      await saveAsnDraft(view, settings);
      toast(t("Saved the schedule"));
      await onSaved();
    },
  });
}

async function removeAsn(view, asn, onSaved) {
  const settings = asnSettings(view.settings);
  const ok = await confirmDialog({
    title: t("Remove {name}?", { name: asn.name }),
    body: t("Its set is no longer fetched. WAF rules and XDP lists that name it stop matching."),
    action: t("Remove"),
  });
  if (!ok) return;
  settings.numbers = settings.numbers.filter((raw) => String(raw).replace(/^as/i, "") !== String(asn.number));
  await saveAsnDraft(view, settings);
  toast(t("Removed {name}", { name: asn.name }));
  await onSaved();
}

async function removeGroup(view, name, onSaved) {
  const settings = asnSettings(view.settings);
  const ok = await confirmDialog({
    title: t("Remove {name}?", { name: `group:${name}` }),
    body: t("Members that no other group or the AS list names are no longer fetched. WAF rules and XDP lists that name the group stop matching."),
    action: t("Remove"),
  });
  if (!ok) return;
  delete settings.groups[name];
  await saveAsnDraft(view, settings);
  toast(t("Removed {name}", { name: `group:${name}` }));
  await onSaved();
}

function asnUse(used, name) {
  return [used[name]?.rules && t("WAF rules"), used[name]?.xdp && t("XDP drop"), used[name]?.xdp_pass && t("XDP pass")].filter(Boolean).join(", ") || t("Nothing");
}

function asnsSection(onChanged) {
  const box = el("div");
  const filter = { text: "", members: false };
  let latest = null;
  const watcher = poller(async () => {
    try {
      const view = await api.asns();
      latest = view;
      draw(view);
      return view;
    } catch (err) {
      fill(box, notice("bad", t("ASN sets could not be loaded"), err.message));
      return null;
    }
  }, (view) => jobRunning(pickReport(view.nodes)));

  function draw(view) {
    const report = pickReport(view.nodes);
    const sets = report?.asns ?? [];
    const used = view.used ?? {};
    const settings = asnSettings(view.settings);
    const listed = new Set(settings.numbers.map((raw) => String(raw).replace(/^as/i, "")));
    const states = new Map(sets.map((set) => [set.name, set]));
    const refreshed = async () => {
      await watcher.run();
      onChanged();
    };
    const groupRows = Object.entries(settings.groups).map(([name, members]) => ({ name, members, set: states.get(`group-${name}`) }));
    const needle = filter.text.trim().toLowerCase();
    const asnRows = sets.filter((asn) => asn.number !== null).filter((asn) => {
      if (needle) return `${asn.name} ${asn.holder ?? ""} ${asn.groups.join(" ")}`.toLowerCase().includes(needle);
      return filter.members || listed.has(String(asn.number)) || asn.groups.length === 0;
    });
    const hidden = sets.filter((asn) => asn.number !== null).length - asnRows.length;

    fill(box,
      nodeErrors(view.nodes),
      el(
        "div.table-tools",
        progressLine(report, (n) => tn(n, "{n} set", "{n} sets")),
        el(
          "div.table-tools-end",
          button(t("Add an AS"), () => addAsnDialog(refreshed), { kind: "primary", name: "bx-plus" }),
          button(t("New group"), () => groupDialog(view, null, refreshed), { name: "bx-folder-plus" }),
          (view.lists ?? []).length > 0 && button(t("Lists"), () => asnListsDialog(view, refreshed), { name: "bx-list-ul" }),
          button(t("Schedule"), () => asnScheduleDialog(view, refreshed), { name: "bx-time" }),
          button(t("Update all"), async () => {
            await api.updateAsns();
            toast(t("Updating every AS from RIPEstat"));
            await watcher.run();
          }, { name: "bx-refresh" }),
        ),
      ),
      groupRows.length > 0 && el(
        "div",
        el("h3", t("Groups")),
        table(
          [
            { title: t("Group"), mono: true, cell: (group) => `group:${group.name}` },
            {
              title: t("Members"),
              cell: (group) => el(
                "div",
                tn(group.members.length, "{n} AS", "{n} AS"),
                el("div.hint.mono", group.members.slice(0, 6).join(", ") + (group.members.length > 6 ? ", …" : "")),
              ),
            },
            { title: t("IPv4 / IPv6"), cell: (group) => (group.set ? `${count(group.set.state.prefixes_v4)} / ${count(group.set.state.prefixes_v6)}` : "—") },
            { title: t("Used by"), cell: (group) => asnUse(used, `group-${group.name}`) },
            { title: t("Status"), cell: (group) => (group.set ? statusCell(sourceStatus(group.set.state), group.set.state) : t("Waiting for the first fetch")) },
            {
              title: "",
              cell: (group) => el(
                "div.row-actions",
                button(t("Edit"), () => groupDialog(latest ?? view, group.name, refreshed), { kind: "quiet", name: "bx-edit" }),
                button(t("Show members"), () => {
                  filter.text = group.name;
                  draw(latest ?? view);
                }, { kind: "quiet", name: "bx-filter" }),
                button(t("Remove"), () => removeGroup(latest ?? view, group.name, refreshed), { kind: "quiet", name: "bx-trash" }),
              ),
            },
          ],
          groupRows,
          { rowKey: (group) => group.name },
        ),
      ),
      el("h3", t("AS sets")),
      el(
        "div.table-tools",
        searchInput(filter.text, (value) => {
          filter.text = value;
          draw(latest ?? view);
        }, t("Filter by AS, holder or group")),
        groupRows.length > 0 && toggle(filter.members, (on) => {
          filter.members = on;
          draw(latest ?? view);
        }, t("Show the members of groups")),
      ),
      sets.length === 0
        ? empty(t("No AS yet"), t("Add an AS by number, here or from a request log row, or make a group."))
        : asnRows.length === 0
          ? (hidden > 0 && !needle ? null : empty(t("Nothing matches")))
          : table(
            [
              { title: t("Set"), mono: true, cell: (asn) => asn.name },
              {
                title: t("Holder"),
                cell: (asn) => el(
                  "div",
                  asn.holder ?? "—",
                  asn.groups.length > 0 && el("div.hint", t("In {groups}", { groups: asn.groups.map((group) => `group:${group}`).join(", ") })),
                ),
              },
              { title: t("IPv4 / IPv6"), cell: (asn) => `${count(asn.state.prefixes_v4)} / ${count(asn.state.prefixes_v6)}` },
              { title: t("Last update"), cell: (asn) => ago(asn.state.last_success) },
              { title: t("Used by"), cell: (asn) => asnUse(used, asn.name) },
              { title: t("Status"), cell: (asn) => statusCell(sourceStatus(asn.state), asn.state) },
              {
                title: "",
                cell: (asn) => el(
                  "div.row-actions",
                  button(t("Update"), async () => {
                    await api.updateAsns([asn.name]);
                    await watcher.run();
                  }, { kind: "quiet", name: "bx-refresh" }),
                  asn.state.held && button(t("Apply anyway"), async () => {
                    await api.applyHeldAsn(asn.name);
                    toast(t("Applied the held result of {name}", { name: asn.name }));
                    await refreshed();
                  }, { kind: "quiet", name: "bx-check" }),
                  button(t("History"), async () => {
                    historyDialog(t("History of {name}", { name: asn.name }), await api.asnHistory(asn.name));
                  }, { kind: "quiet", name: "bx-history" }),
                  listed.has(String(asn.number)) && button(t("Remove"), () => removeAsn(latest ?? view, asn, refreshed), { kind: "quiet", name: "bx-trash" }),
                ),
              },
            ],
            asnRows,
            { rowKey: (asn) => asn.name },
          ),
      !needle && hidden > 0 && el("p.hint", tn(hidden, "{n} AS that only a group names is hidden.", "{n} AS that only groups name are hidden.")),
    );
  }

  watcher.run();
  return {
    node: section(t("Networks by AS"), t("What each AS announces in BGP, from RIPEstat, for WAF asn_rules and the XDP asn preset."), box),
    stop: () => watcher.stop(),
  };
}

function feedDetails(set) {
  const figures = set.feed_state;
  if (!figures) return null;
  const { bogons, protected: kept, too_broad: broad } = figures.removed;
  const parts = [tn(figures.entries, "{n} entry", "{n} entries")];
  parts.push(bogons + kept + broad === 0
    ? t("guards removed nothing")
    : t("guards removed {bogons} non-global, {kept} protected, {broad} too broad", { bogons: count(bogons), kept: count(kept), broad: count(broad) }));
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
    el("span.hint", set.feed === "countries" || set.feed === "asns" ? t(" from RIPEstat") : t(" from feed {feed}", { feed: set.feed })),
    !set.in_l7 && el("span.hint", t(" · XDP only while XDP enforces it")),
    feedDetails(set),
  );
}

function uploadSection(refresh, initial = "malicious") {
  const draft = { category: initial, file: null, xdp: false };
  const picker = el("input", {
    type: "file",
    accept: ".cidr,.txt,.csv,.tsv,.json,text/plain,text/csv,application/json",
    onchange: (event) => {
      [draft.file] = event.target.files;
    },
  });
  const xdpToggle = el("div", toggle(false, (value) => { draft.xdp = value; }, t("Also block at L3 with XDP")));
  xdpToggle.hidden = !["geoip", "malicious", "asn"].includes(initial);

  return section(
    t("Upload a list"),
    t("A .cidr file holds one IP, subnet or range (a.b.c.d-e.f.g.h) per line. A .txt, .csv or .json list is rewritten as .cidr: the first address on each line or row is kept, and in JSON every quoted address. Uploading a name that exists replaces it."),
    el(
      "div.field-grid",
      field(t("File"), picker),
      field(t("Kind of list"), select(initial, CATEGORIES.map(([value, label]) => [value, label]), (value) => {
        draft.category = value;
        const noXdp = !["geoip", "malicious", "asn"].includes(value);
        xdpToggle.hidden = noXdp;
        if (noXdp) draft.xdp = false;
      })),
    ),
    xdpToggle,
    button(t("Upload list"), async () => {
      if (!draft.file) {
        toast(t("Choose a .cidr, .txt, .csv or .json file first."), "bad");
        return;
      }
      const sets = await api.uploadIpSet(draft.category, draft.file.name, draft.file, draft.xdp);
      const stored = /\.cidr$/i.test(draft.file.name) ? draft.file.name : `${draft.file.name.replace(/\.[^.]*$/, "")}.cidr`;
      const uploaded = sets.find((set) => set.category === draft.category && set.file === stored);
      if (draft.xdp && uploaded?.preset_enabled === false) {
        const preset = PRESET_SWITCHES[draft.category][1];
        toast(t("Uploaded {name}. It goes to XDP once {preset} is on under Network firewall", { name: draft.file.name, preset }), "warn");
      } else {
        toast(t("Uploaded {name}", { name: draft.file.name }));
      }
      picker.value = "";
      draft.file = null;
      refresh(sets);
    }, { kind: "primary", name: "bx-upload" }),
  );
}

const XDP_ACTIONS = [
  ["continue", t("Continue to L7")],
  ["pass", t("Pass, skip further filtering")],
  ["drop", t("Drop")],
];

const ENTRY = /^[0-9a-f:.]+(\/\d{1,3})?(-[0-9a-f:.]+)?$/i;

// Reads pasted lines, CSV cells and .txt lists alike: any cell that looks like an address, prefix or range.
function addressLines(text) {
  const kept = [];
  let skipped = 0;
  for (const line of text.split(/\r?\n/)) {
    for (const cell of line.split("#")[0].split(/[\s,;]+/)) {
      if (!cell) continue;
      const token = cell.replace(/^["']|["']$/g, "");
      if (ENTRY.test(token) && /[.:]/.test(token)) kept.push(token);
      else skipped += 1;
    }
  }
  return { kept: [...new Set(kept)], skipped };
}

function customSetSection(refresh) {
  const draft = { name: "", text: "", xdp: false };
  const area = textarea("", (value) => { draft.text = value; }, {
    rows: 8,
    class: "input mono",
    placeholder: "203.0.113.10\n198.51.100.0/24\n2001:db8::/32",
  });
  const picker = el("input", {
    type: "file",
    accept: ".txt,.csv,.cidr,text/plain,text/csv",
    onchange: async (event) => {
      const [file] = event.target.files;
      if (!file) return;
      const text = await file.text();
      draft.text = draft.text ? `${draft.text.trimEnd()}\n${text}` : text;
      area.value = draft.text;
      if (!draft.name) draft.name = file.name.replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9._-]/g, "-");
      nameInput.value = draft.name;
      picker.value = "";
    },
  });
  const nameInput = input("", (value) => { draft.name = value.trim(); }, {
    class: "input mono",
    placeholder: "office-vpn",
  });
  return section(
    t("Create an IP set"),
    t("Name a list of IPv4 and IPv6 addresses, prefixes or ranges (a.b.c.d-e.f.g.h). Paste them or load a .txt or .csv file; every address in it is kept. Creating a name that exists replaces its content. Reference the set by name: under a domain's WAF rules, in Always allow or Always block as set:NAME, and with Block at L3 for XDP."),
    el(
      "div.field-grid",
      field(t("Set name"), nameInput, t("Letters, digits, dots, dashes and underscores.")),
      field(t("Load a file"), picker),
    ),
    field(t("Addresses"), area),
    toggle(false, (value) => { draft.xdp = value; }, t("Also block at L3 with XDP")),
    button(t("Create set"), async () => {
      const name = draft.name.replace(/\.cidr$/i, "");
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) {
        toast(t("Give the set a name made of letters, digits, dots, dashes and underscores."), "bad");
        return;
      }
      const { kept, skipped } = addressLines(draft.text);
      if (kept.length === 0) {
        toast(t("No address, prefix or range found in the text."), "bad");
        return;
      }
      const sets = await api.uploadIpSet("malicious", `${name}.cidr`, `${kept.join("\n")}\n`, draft.xdp);
      toast(`${tn(kept.length, "Saved {name} with {n} entry", "Saved {name} with {n} entries", { name })}${skipped ? t(", skipped as unreadable: {skipped}", { skipped }) : ""}`);
      draft.text = "";
      area.value = "";
      refresh(sets);
    }, { kind: "primary", name: "bx-plus" }),
  );
}

const TABS = [
  ["feeds", t("Feeds & presets"), []],
  ["custom", t("Your IP sets"), ["malicious"], (set) => !set.feed],
  ["countries", t("Countries"), ["geoip"]],
  ["threats", t("Bad networks"), ["malicious"], (set) => Boolean(set.feed)],
  ["bots", t("Known bots"), ["bots"]],
  ["uptime", t("Uptime monitors"), ["uptime"]],
  ["agents", t("User-Agent sets"), []],
  ["asn", t("ASN sets"), ["asn"]],
  ["proxies", t("Trusted proxies"), ["proxies"]],
];

const TAB_NOTES = {
  threats: [t("Threat feeds"), t("Lists of known bad networks, kept current from their URL. Add one from the presets, then choose what each domain does with it under WAF rules, Bad networks.")],
  bots: [t("Known bots"), t("Turn on Fake search crawlers under a domain's WAF rules to refuse a crawler User-Agent from outside these networks. Add Googlebot and Bingbot from the presets.")],
  uptime: [t("Uptime monitors"), t("Requests from these addresses are answered directly when a domain's uptime monitor option is on, so monitors never meet a challenge.")],
  proxies: [t("Trusted proxies"), t("Set by hand: upload the address list of your load balancer or CDN, then name the set under Settings, Listeners, Trusted proxies. It is never refreshed on a timer.")],
  custom: [t("Your IP sets"), t("Named lists you create once and attach to any number of domains: as a rule under WAF rules, as set:NAME in Always allow or Always block, or at L3 with XDP.")],
};

function setsTable(inCategory, draw) {
  if (inCategory.length === 0) return empty(t("Nothing loaded here yet"));
  return table(
    [
      { title: t("Set"), cell: setName },
      { title: t("IPv4 subnets"), cell: (set) => count(set.ipv4_prefixes) },
      { title: t("IPv6 subnets"), cell: (set) => count(set.ipv6_prefixes) },
      {
        title: t("Skipped lines"),
        cell: (set) => (set.invalid_lines > 0 ? count(set.invalid_lines) : t("None")),
      },
      {
        title: t("At L3 (XDP)"),
        cell: (set) => {
          if (set.xdp === null || set.xdp === undefined) return t("Not applicable");
          const current = set.xdp_pass ? "pass" : set.xdp ? "drop" : "continue";
          return select(current, XDP_ACTIONS, async (action) => {
            try {
              draw(await api.setIpSetXdp(set.category, set.file, action));
              const preset = PRESET_SWITCHES[set.category]?.[1];
              if (action === "drop" && set.preset_enabled === false) {
                toast(t("{name} is dropped once {preset} is on under Network firewall", { name: set.name, preset }), "warn");
              } else {
                toast(t("{name}: {action}", { name: set.name, action: XDP_ACTIONS.find(([value]) => value === action)[1] }));
              }
            } catch (err) {
              toast(err.message, "bad");
              draw(await api.ipSets());
            }
          }, { "aria-label": t("Action for {name} at L3", { name: set.name }) });
        },
      },
      {
        title: "",
        cell: (set) => set.feed ? "" :
          button("", async () => {
            const sure = await confirmDialog({
              title: t("Delete {name}?", { name: set.name }),
              body: t("Rules naming this set stop matching, on every node."),
              action: t("Delete set"),
            });
            if (!sure) return;
            draw(await api.deleteIpSet(set.category, set.file));
            toast(t("Deleted {name}", { name: set.name }));
          }, { name: "bx-trash", title: t("Delete {name}", { name: set.name }), kind: "quiet" }),
      },
    ],
    inCategory,
    { rowKey: (set) => set.name },
  );
}

export async function render(root, [requested]) {
  const tab = TABS.find(([key]) => key === requested) ?? TABS[0];
  const [key, , categories, only = () => true] = tab;
  const lists = el("div");
  const tabBar = el("div");
  let sets = [];
  const long = longList(
    t("Search"),
    (set) => (set.category === "geoip" && isCountryCode(set.name) ? countryLabel(set.name) : set.name),
    (rows) => setsTable(rows, draw),
  );

  const drawTabs = () => {
    const counted = (entry) => sets.filter((set) => entry[2].includes(set.category) && (entry[3] ?? (() => true))(set)).length;
    tabBar.replaceChildren(tabs(TABS.map((entry) => [`#/ipsets/${entry[0]}`, entry[1], entry[2].length ? counted(entry) : null]), `#/ipsets/${key}`));
  };

  function draw(next) {
    sets = next;
    drawTabs();
    if (categories.length === 0) {
      lists.replaceChildren();
      return;
    }
    const [, label, hint] = CATEGORIES.find(([value]) => value === categories[0]);
    const note = TAB_NOTES[key];
    lists.replaceChildren(
      section(
        note ? note[0] : t("Set files"),
        note ? note[1] : `${label}: ${hint}`,
        long.node,
      ),
    );
    long.update(sets.filter((set) => categories.includes(set.category) && only(set)));
  }

  const refreshSets = async () => {
    try {
      draw(await api.ipSets());
    } catch (err) {
      lists.replaceChildren(notice("bad", t("IP sets could not be loaded"), err.message));
    }
  };

  const sections = [];
  if (key === "feeds") sections.push(feedsSection(refreshSets));
  if (key === "countries") sections.push(countriesSection(refreshSets));
  if (key === "asn") sections.push(asnsSection(refreshSets));
  if (key === "agents") sections.push(agentsTab());
  const uploadsHere = ["countries", "asn", "bots", "uptime", "proxies", "custom", "threats"].includes(key);
  const uploadCategory = { countries: "geoip", asn: "asn", bots: "bots", uptime: "uptime", proxies: "proxies", custom: "malicious", threats: "malicious" }[key];
  const feedLink = ["threats", "bots", "uptime"].includes(key)
    ? notice("info", t("Kept current from a URL"), t("Feeds and their schedules are set under Feeds & presets."), el("a", { href: "#/ipsets/feeds" }, t("Open feeds & presets")))
    : null;

  root.append(
    header(t("IP sets"), t("Lists of addresses your rules can use: ready-made ones that update themselves, countries, and your own.")),
    tabBar,
    feedLink ?? "",
    ...sections.map((part) => part.node),
    key === "custom" ? customSetSection(draw) : "",
    lists,
    uploadsHere
      ? key === "proxies"
        ? uploadSection(draw, uploadCategory)
        : fold(t("Upload a list"), t("Add a file of addresses by hand instead of a list that updates itself."), uploadSection(draw, uploadCategory))
      : "",
  );

  await refreshSets();
  return () => sections.forEach((part) => part.stop());
}
