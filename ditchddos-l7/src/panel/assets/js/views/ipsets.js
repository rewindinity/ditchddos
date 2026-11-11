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
  section,
  select,
  statusDot,
  textarea,
  table,
  tabs,
  toast,
  toggle,
} from "../ui.js";

const CATEGORIES = [
  ["geoip", "Countries", "Named after the country code, such as PL.cidr."],
  ["malicious", "Bad networks and your IP sets", "Threat feeds such as Spamhaus DROP, and lists of your own that any domain's WAF rules can name."],
  ["bots", "Known bots", "Networks search engines crawl from, which tell a real Googlebot from one that only claims to be."],
  ["uptime", "Uptime monitors", "Addresses of the monitors you use."],
  ["proxies", "Trusted proxies", "Load balancers and CDNs that listeners.trusted_proxies may name."],
  ["asn", "Networks by AS", "AS16509.cidr for one AS, group-hosting.cidr for a group. WAF rules name them AS16509 or group:hosting."],
];

const INTERVALS = [
  ["manual", "Manual"],
  ["1h", "Every hour"],
  ["6h", "Every 6 hours"],
  ["12h", "Every 12 hours"],
  ["24h", "Every 24 hours"],
  ["7d", "Every 7 days"],
  ["cron", "Custom cron"],
];
const POLL_MS = 2000;

// Like el(), skips false, null and undefined, which native replaceChildren would print.
function fill(node, ...children) {
  node.replaceChildren(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
}

// The preview comes from the node's own cron parser, so it shows exactly when the feed will run.
function scheduleControls(initial, onChange, of = "feed") {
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
    : [...INTERVALS.slice(0, -1), [choice, `Every ${choice}`], INTERVALS.at(-1)];

  const preview = el("p.hint", { "aria-live": "polite" });
  const cronRow = el(
    "div.field-grid",
    field("Cron expression", input(cron, (value) => {
      cron = value;
      changed();
    }, { class: "input mono", placeholder: "15 */6 * * *" }), "Minute, hour, day of month, month, day of week."),
    field("Time zone", select(zone, [["utc", "UTC"], ["local", "The node's local time"]], (value) => {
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
      preview.textContent = "Runs only when updated by hand.";
      return;
    }
    timer = setTimeout(async () => {
      asked += 1;
      const mine = asked;
      try {
        const { runs } = await api.schedulePreview(schedule, of);
        if (mine !== asked) return;
        preview.textContent = `Next runs, in your time: ${runs.map((at) => dateTime(at)).join(" · ")}`;
      } catch (err) {
        if (mine === asked) preview.textContent = err.message;
      }
    }, 250);
  }

  const node = el(
    "div",
    field("Schedule", select(choice, options, (value) => {
      choice = value;
      changed();
    })),
    cronRow,
    preview,
  );
  changed();
  return node;
}

function historyDialog(title, records) {
  formDialog({
    title,
    fields: [
      records.length === 0
        ? empty("No runs recorded yet")
        : table(
            [
              { title: "When", cell: (run) => dateTime(run.started_at) },
              { title: "Trigger", cell: (run) => run.trigger.replace("_", " ") },
              { title: "Outcome", cell: (run) => run.outcome },
              { title: "Entries", cell: (run) => `${count(run.entries_before)} → ${count(run.entries_after)}` },
              { title: "Took", cell: (run) => `${(run.duration_ms / 1000).toFixed(1)} s` },
              { title: "Detail", cell: (run) => run.error ?? removedLine(run.removed) },
            ],
            records,
          ),
    ],
    submit: "Close",
    onSubmit: async () => {},
  });
}

function removedLine(removed) {
  if (!removed) return "";
  const { bogons, protected: kept, too_broad: broad } = removed;
  return bogons + kept + broad === 0
    ? ""
    : `Guards removed ${count(bogons)} non-global, ${count(kept)} protected, ${count(broad)} too broad`;
}

const FEED_STATUS = {
  ok: ["good", "OK"],
  failed: ["bad", "Failed"],
  held: ["warn", "Held for review"],
  stale: ["warn", "Stale"],
  pending: ["idle", "Not fetched yet"],
};

function statusCell(status, state, running) {
  if (running) return statusDot("idle", "Running");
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
  if (!state?.last_change) return "None yet";
  const delta = state.last_change_entries ?? 0;
  return `${delta >= 0 ? "+" : "−"}${count(Math.abs(delta))}, ${ago(state.last_change)}`;
}

// A view per node; this node's when it fetches, else the first that answered.
function pickReport(nodes) {
  return (nodes ?? []).find((node) => node.local && node.report?.fetches_here)?.report
    ?? (nodes ?? []).find((node) => node.report?.fetches_here)?.report
    ?? (nodes ?? []).find((node) => node.report)?.report;
}

function nodeErrors(nodes) {
  const failed = (nodes ?? []).filter((node) => node.error);
  return failed.length === 0
    ? null
    : notice("warn", "Some nodes did not answer", failed.map((node) => `${node.node}: ${node.error}`).join("; "));
}

const FEED_CATEGORIES = [
  ["malicious", "Bad networks"],
  ["bots", "Known bots"],
  ["uptime", "Uptime monitors"],
  ["proxies", "Trusted proxies"],
  ["geoip", "Countries"],
];
const FEED_FORMATS = [
  ["plain", "One address, prefix or range per line"],
  ["columns", "The first address or prefix on each line"],
  ["json", "JSON, such as a search engine's crawler list"],
  ["csv", "A country CSV database"],
  ["archive", "A .tar.gz or .zip of country files"],
];

function feedDialog(view, existing, save) {
  const draft = existing
    ? structuredClone(existing)
    : { name: "", category: "malicious", url: "", format: "plain", schedule: { every: "12h" } };
  const xdpOnly = () => Array.isArray(draft.layers) && draft.layers.length === 1 && draft.layers[0] === "xdp";
  const preset = draft.preset ? view.presets.find((entry) => entry.name === draft.preset) : null;
  const fields = preset
    ? [el("p", `Preset ${preset.name}: ${preset.url}`)]
    : [
        field("Name", input(draft.name, (value) => { draft.name = value.trim(); }, {
          required: true,
          class: "input mono",
          placeholder: "my-blocklist",
          readonly: Boolean(existing),
        }), "Also the file name, under the category's folder."),
        field("Kind of list", select(draft.category ?? "malicious", FEED_CATEGORIES, (value) => { draft.category = value; })),
        field("URL", input(draft.url ?? "", (value) => { draft.url = value.trim(); }, {
          required: true,
          class: "input mono",
          placeholder: "https://example.com/list.txt",
        }), "HTTPS only."),
        field("Format", select(draft.format ?? "plain", FEED_FORMATS, (value) => { draft.format = value; }), "A country database needs the Countries kind."),
      ];
  formDialog({
    title: existing ? `Edit ${existing.name}` : "Add a feed from a URL",
    fields: [
      ...fields,
      scheduleControls(draft.schedule ?? (preset ? { every: preset.every } : null), (schedule) => { draft.schedule = schedule; }),
      field(
        "Refuse a result with fewer entries than",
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
      }, "Keep it in XDP only", "For large drop lists: L7 leaves it out while XDP enforces it, and loads it again within a second when XDP stops."),
    ],
    submit: existing ? "Save feed" : "Add feed",
    onSubmit: async () => {
      if (preset && draft.schedule?.every === preset.every) delete draft.schedule;
      await save(draft);
      toast(`Saved ${draft.name}`);
    },
  });
}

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
        el("p.hint", `${FEED_CATEGORIES.find(([value]) => value === preset.category)?.[1] ?? preset.category}, every ${preset.every}, from ${host}`),
        configured.has(preset.name)
          ? statusDot("good", "Added")
          : button("Add", () => add(preset), { name: "bx-plus" }),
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
      report && !report.fetches_here && notice("info", "This node fetches no feeds", "The panel fetches them and sends the files to the workers."),
      el("h3.subhead", "Presets"),
      presetGallery(view, (preset) => save([...sources, { name: preset.name, preset: preset.name }])
        .then(() => toast(`Added ${preset.name}; it is fetched shortly`))),
      el(
        "div.table-tools",
        el("h3.subhead", "Sources"),
        el("div.table-tools-end", button("Add a feed from a URL", () => feedDialog(view, null, (draft) => save([...sources, draft])), { name: "bx-link" })),
      ),
      sources.length === 0
        ? empty("No feeds yet", "Add a preset above or a list of your own.")
        : table(
            [
              {
                title: "Name",
                cell: (source) => el("div", el("strong", source.name), el("div.hint", states.get(source.name)?.file ?? "")),
              },
              {
                title: "Kind",
                cell: (source) => {
                  const category = states.get(source.name)?.category ?? source.category;
                  return FEED_CATEGORIES.find(([value]) => value === category)?.[1] ?? category ?? "";
                },
              },
              { title: "Last success", cell: (source) => ago(states.get(source.name)?.state.last_success) },
              {
                title: "Next run",
                cell: (source) => {
                  const next = states.get(source.name)?.state.next_run;
                  return next ? dateTime(next) : "By hand";
                },
              },
              {
                title: "IPv4 / IPv6",
                cell: (source) => {
                  const state = states.get(source.name)?.state;
                  return state ? `${count(state.prefixes_v4)} / ${count(state.prefixes_v6)}` : "";
                },
              },
              { title: "Last change", cell: (source) => changeLine(states.get(source.name)?.state) },
              {
                title: "Status",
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
                    button("Update now", async () => {
                      const nodes = await api.updateFeed(source.name);
                      const failed = nodes.flatMap((node) => [
                        ...(node.error ? [`${node.node}: ${node.error}`] : []),
                        ...(node.result ?? []).filter((run) => run.error).map((run) => `${node.node}: ${run.error}`),
                      ]);
                      if (failed.length > 0) toast(failed.join("; "), "bad");
                      else toast(`Updated ${source.name}`);
                      await reload();
                      onChanged();
                    }, { kind: "quiet", name: "bx-refresh" }),
                    feed?.state.held && button("Apply anyway", async () => {
                      await api.applyHeldFeed(source.name);
                      toast(`Applied the held result of ${source.name}`);
                      await reload();
                      onChanged();
                    }, { kind: "quiet", name: "bx-check" }),
                    button("History", async () => {
                      historyDialog(`History of ${source.name}`, await api.feedHistory(source.name));
                    }, { kind: "quiet", name: "bx-history" }),
                    button("Edit", () => feedDialog(view, source, (draft) => replace(index, draft)), { kind: "quiet", name: "bx-edit" }),
                    button("", async () => {
                      const sure = await confirmDialog({
                        title: `Remove ${source.name}?`,
                        body: "The feed stops updating and its file is removed on every node.",
                        action: "Remove feed",
                      });
                      if (!sure) return;
                      await save(sources.filter((_, at) => at !== index));
                      toast(`Removed ${source.name}`);
                    }, { kind: "quiet", name: "bx-trash", title: `Remove ${source.name}` }),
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
      fill(box, notice("bad", "Feeds could not be loaded", err.message));
    }
  }

  reload();
  return {
    node: section("Feeds from URLs", "Lists downloaded on a schedule, through guards that drop non-global, protected and overly broad entries and hold a result that shrank too much. Only these refresh on their own; uploaded lists change when you upload them again.", box),
    stop: () => {},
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
      el("span.hint", `${count(progress.done)} of ${count(progress.total)} ${noun}${progress.current ? `, now ${progress.current}` : ""}`),
    );
  }
  const failed = progress.results.filter((result) => result.outcome === "failed" || result.outcome === "rejected");
  return el("p.hint", `Last run ${ago(progress.finished_at)}: ${count(progress.results.length)} ${noun}${failed.length > 0 ? `, ${count(failed.length)} failed (${failed.map((result) => result.iso ?? result.name).join(", ")})` : ""}.`);
}

function lastResult(report, key, name) {
  const result = report?.progress?.results?.find((entry) => entry[key] === name);
  if (!result) return "";
  return result.error ? `${result.outcome}: ${result.error}` : result.outcome;
}

function countriesDialog(settings, feedNames, save) {
  const draft = structuredClone(settings ?? { provider: "ripe", codes: [] });
  let overrides = Object.entries(draft.overrides ?? {}).map(([iso, provider]) => `${iso}=${provider}`);
  const providers = [["ripe", "RIPEstat"], ["upload", "Uploaded by you"], ...feedNames.map((name) => [name, `Feed ${name}`])];
  formDialog({
    title: "Countries",
    fields: [
      field("Country codes", linesInput(draft.codes ?? [], (lines) => {
        draft.codes = lines.flatMap((line) => line.split(/[\s,]+/)).map((code) => code.trim().toUpperCase()).filter(Boolean);
      }, { class: "input mono", rows: 3, placeholder: "PL, DE, CN" }), "ISO 3166-1 codes, separated by commas, spaces or lines."),
      field("Source", select(draft.provider ?? "ripe", providers, (value) => { draft.provider = value; })),
      field("Other sources for some countries", linesInput(overrides, (lines) => { overrides = lines; }, { class: "input mono", rows: 2, placeholder: "PL=upload" }), "One per line: code=source."),
      scheduleControls(draft.schedule ?? { every: "24h" }, (schedule) => { draft.schedule = schedule; }, "ripestat"),
    ],
    submit: "Save countries",
    onSubmit: async () => {
      draft.overrides = {};
      for (const line of overrides) {
        const [iso, provider] = line.split("=").map((part) => part.trim());
        if (!iso || !provider) throw new Error(`"${line}" is not code=source.`);
        draft.overrides[iso.toUpperCase()] = provider;
      }
      await save(draft.codes.length === 0 && Object.keys(draft.overrides).length === 0 ? null : draft);
      toast("Saved the countries");
    },
  });
}

const LAYOUTS = [
  ["dbip_country_lite", "DB-IP Country Lite: start, end, country"],
  ["maxmind_geolite2", "MaxMind GeoLite2 Country, the vendor's zip"],
  ["custom", "My own columns"],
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
      fill(previewBox, el("p.hint", "Choose a file to see what it holds."));
      return;
    }
    fill(previewBox, el("p.hint", "Reading…"));
    try {
      const report = await api.importCountries(query(true), file);
      const { database } = report;
      const rows = database.sample ?? [];
      const width = Math.max(0, ...rows.map((row) => row.length));
      fill(previewBox, 
        el("p.hint", `${count(database.rows)} rows, ${count(report.countries.length)} countries${database.invalid_rows ? `, ${count(database.invalid_rows)} rows unreadable${database.first_invalid ? ` such as "${database.first_invalid}"` : ""}` : ""}${database.unknown_country ? `, ${count(database.unknown_country)} with an unknown country` : ""}.`),
        rows.length > 0 && table(
          Array.from({ length: width }, (_, column) => ({ title: `Column ${column + 1}`, mono: true, cell: (row) => row[column] ?? "" })),
          rows,
        ),
        report.skipped.length > 0 && el("p.hint", `Left alone, since another source fills them: ${report.skipped.map((entry) => `${entry.iso} (${entry.written_by})`).join(", ")}.`),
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
      el("p.hint", "Columns count from 1. Name the network column, or the start and end columns."),
      el("div.field-grid", column("network", "Network"), column("start", "Range start"), column("end", "Range end"), column("country", "Country")),
      toggle(options.header, (on) => {
        options.header = on;
        preview();
      }, "The first line is a header"),
    );
  };
  drawCustom();

  formDialog({
    title: "Import a country database",
    intro: "Each country it holds becomes its set, except those another source fills.",
    fields: [
      field("File", el("input", {
        type: "file",
        accept: ".csv,.gz,.zip,.tar.gz,.tgz",
        onchange: (event) => {
          [file] = event.target.files;
          preview();
        },
      })),
      field("Kind of file", select(options.format, [["csv", "CSV, plain, gzipped or zipped"], ["archive", "Archive of <code>.cidr files"]], (value) => {
        options.format = value;
        drawCustom();
        preview();
      })),
      field("CSV layout", select(options.layout, LAYOUTS, (value) => {
        options.layout = value;
        drawCustom();
        preview();
      })),
      customBox,
      field("Only these countries", input("", (value) => { options.only = value; }, { class: "input mono", placeholder: "Every country in the file" })),
      previewBox,
    ],
    submit: "Import",
    onSubmit: async () => {
      if (!file) throw new Error("Choose a file first.");
      const report = await api.importCountries(query(false), file);
      const updated = report.countries.filter((country) => country.outcome === "updated").length;
      toast(`Imported ${count(report.countries.length)} countries, ${count(updated)} changed`);
      onImported();
    },
  });
  preview();
}

function countriesSection(onChanged) {
  const box = el("div");
  const watcher = poller(async () => {
    try {
      const [view, feeds] = await Promise.all([api.countries(), api.feeds().catch(() => null)]);
      draw(view, feeds);
      return view;
    } catch (err) {
      fill(box, notice("bad", "Countries could not be loaded", err.message));
      return null;
    }
  }, (view) => jobRunning(pickReport(view.nodes)));

  function draw(view, feeds) {
    const report = pickReport(view.nodes);
    const countries = report?.countries ?? [];
    const used = view.used ?? {};
    const databaseFeeds = (feeds?.sources ?? [])
      .filter((source) => ["csv", "archive"].includes(source.format))
      .map((source) => source.name);
    const save = async (settings) => {
      await api.saveCountries(settings);
      await watcher.run();
      onChanged();
    };
    fill(box, 
      nodeErrors(view.nodes),
      notice(
        "info",
        "Registered, not geolocated",
        "RIPEstat lists the addresses the registries assigned to a country, which includes space that is unannounced or used abroad. Import a geolocation database where it matters where an address is actually used.",
      ),
      el(
        "div.table-tools",
        progressLine(report, "countries"),
        el(
          "div.table-tools-end",
          button("Choose countries", () => countriesDialog(view.settings, databaseFeeds, save), { kind: "primary", name: "bx-cog" }),
          button("Update all", async () => {
            await api.updateCountries();
            toast("Updating every country from RIPEstat");
            await watcher.run();
          }, { name: "bx-refresh" }),
          button("Import a database", () => importDialog(() => {
            watcher.run();
            onChanged();
          }), { name: "bx-upload" }),
        ),
      ),
      countries.length === 0
        ? empty("No countries yet", "Choose countries for RIPEstat to fill, import a database, or upload a country file below.")
        : table(
            [
              { title: "Country", mono: true, cell: (country) => country.iso },
              {
                title: "Source",
                cell: (country) => ({ ripe: "RIPEstat", upload: "Uploaded" })[country.provider] ?? (country.provider ? `Feed ${country.provider}` : "Uploaded"),
              },
              { title: "IPv4 / IPv6", cell: (country) => `${count(country.state.prefixes_v4)} / ${count(country.state.prefixes_v6)}` },
              { title: "Last update", cell: (country) => ago(country.state.last_success) },
              { title: "Last run", cell: (country) => lastResult(report, "iso", country.iso) },
              {
                title: "Used by",
                cell: (country) => [used[country.iso]?.rules && "GeoIP rules", used[country.iso]?.xdp && "XDP geoblock"].filter(Boolean).join(", ") || "Nothing",
              },
              { title: "Status", cell: (country) => statusCell(sourceStatus(country.state), country.state) },
              {
                title: "",
                cell: (country) => el(
                  "div.row-actions",
                  country.provider === "ripe" && button("Update", async () => {
                    await api.updateCountries([country.iso]);
                    await watcher.run();
                  }, { kind: "quiet", name: "bx-refresh" }),
                  country.state.held && button("Apply anyway", async () => {
                    await api.applyHeldCountry(country.iso);
                    toast(`Applied the held result of ${country.iso}`);
                    await watcher.run();
                    onChanged();
                  }, { kind: "quiet", name: "bx-check" }),
                  button("History", async () => {
                    historyDialog(`History of ${country.iso}`, await api.countryHistory(country.iso));
                  }, { kind: "quiet", name: "bx-history" }),
                ),
              },
            ],
            countries,
            { rowKey: (country) => country.iso },
          ),
    );
  }

  watcher.run();
  return {
    node: section("Countries", "One set per country, from RIPEstat or a database of your own.", box),
    stop: () => watcher.stop(),
  };
}

function addAsnDialog(onAdded) {
  const draft = { number: "", group: "" };
  formDialog({
    title: "Add an AS",
    intro: "What it announces in BGP is fetched from RIPEstat into its own set.",
    fields: [
      field("AS number", input("", (value) => { draft.number = value.trim(); }, { required: true, class: "input mono", placeholder: "AS16509" })),
      field("Group", input("", (value) => { draft.group = value.trim(); }, { class: "input mono", placeholder: "None, or a name such as hosting" }), "A group is created when it does not exist."),
    ],
    submit: "Add AS",
    onSubmit: async () => {
      const view = await api.addAsn(draft.number, draft.group || null);
      toast(`Added ${draft.number}; it is being fetched`);
      onAdded(view);
    },
  });
}

function groupsDialog(settings, save) {
  const draft = structuredClone(settings ?? { provider: "ripe", numbers: [], groups: {} });
  let groups = Object.entries(draft.groups ?? {}).map(([name, members]) => `${name}: ${members.join(", ")}`);
  formDialog({
    title: "AS numbers and groups",
    fields: [
      field("AS numbers", linesInput(draft.numbers ?? [], (lines) => {
        draft.numbers = lines.flatMap((line) => line.split(/[\s,]+/)).filter(Boolean);
      }, { class: "input mono", rows: 3 }), "Each gets a set AS<n>."),
      field("Groups", linesInput(groups, (lines) => { groups = lines; }, { class: "input mono", rows: 4, placeholder: "hosting: AS16509, AS14061, AS24940" }), "One per line: the name, a colon, then its AS numbers. WAF rules name a group as group:<name>."),
      scheduleControls(draft.schedule ?? { every: "24h" }, (schedule) => { draft.schedule = schedule; }, "ripestat"),
    ],
    submit: "Save",
    onSubmit: async () => {
      draft.groups = {};
      for (const line of groups) {
        const split = line.indexOf(":");
        const name = line.slice(0, split).trim();
        const members = line.slice(split + 1).split(/[\s,]+/).filter(Boolean);
        if (split < 0 || !name || members.length === 0) throw new Error(`"${line}" is not name: AS numbers.`);
        draft.groups[name] = members;
      }
      await save(draft.numbers.length === 0 && Object.keys(draft.groups).length === 0 ? null : draft);
      toast("Saved the AS numbers and groups");
    },
  });
}

function asnsSection(onChanged) {
  const box = el("div");
  const watcher = poller(async () => {
    try {
      const view = await api.asns();
      draw(view);
      return view;
    } catch (err) {
      fill(box, notice("bad", "ASN sets could not be loaded", err.message));
      return null;
    }
  }, (view) => jobRunning(pickReport(view.nodes)));

  function draw(view) {
    const report = pickReport(view.nodes);
    const asns = report?.asns ?? [];
    const used = view.used ?? {};
    const refreshed = async () => {
      await watcher.run();
      onChanged();
    };
    fill(box, 
      nodeErrors(view.nodes),
      el(
        "div.table-tools",
        progressLine(report, "sets"),
        el(
          "div.table-tools-end",
          button("Add an AS", () => addAsnDialog(refreshed), { kind: "primary", name: "bx-plus" }),
          button("Groups", () => groupsDialog(view.settings, async (settings) => {
            await api.saveAsns(settings);
            await refreshed();
          }), { name: "bx-cog" }),
          button("Update all", async () => {
            await api.updateAsns();
            toast("Updating every AS from RIPEstat");
            await watcher.run();
          }, { name: "bx-refresh" }),
        ),
      ),
      asns.length === 0
        ? empty("No AS yet", "Add an AS by number, here or from a request log row.")
        : table(
            [
              { title: "Set", mono: true, cell: (asn) => (asn.name.startsWith("group-") ? `group:${asn.name.slice(6)}` : asn.name) },
              {
                title: "Holder or members",
                cell: (asn) => el(
                  "div",
                  asn.holder ?? asn.members.join(", "),
                  asn.groups.length > 0 && el("div.hint", `In ${asn.groups.map((group) => `group:${group}`).join(", ")}`),
                ),
              },
              { title: "IPv4 / IPv6", cell: (asn) => `${count(asn.state.prefixes_v4)} / ${count(asn.state.prefixes_v6)}` },
              { title: "Last update", cell: (asn) => ago(asn.state.last_success) },
              {
                title: "Used by",
                cell: (asn) => [used[asn.name]?.rules && "WAF rules", used[asn.name]?.xdp && "XDP drop", used[asn.name]?.xdp_pass && "XDP pass"].filter(Boolean).join(", ") || "Nothing",
              },
              { title: "Status", cell: (asn) => statusCell(sourceStatus(asn.state), asn.state) },
              {
                title: "",
                cell: (asn) => el(
                  "div.row-actions",
                  asn.number !== null && button("Update", async () => {
                    await api.updateAsns([asn.name]);
                    await watcher.run();
                  }, { kind: "quiet", name: "bx-refresh" }),
                  asn.state.held && button("Apply anyway", async () => {
                    await api.applyHeldAsn(asn.name);
                    toast(`Applied the held result of ${asn.name}`);
                    await refreshed();
                  }, { kind: "quiet", name: "bx-check" }),
                  button("History", async () => {
                    historyDialog(`History of ${asn.name}`, await api.asnHistory(asn.name));
                  }, { kind: "quiet", name: "bx-history" }),
                ),
              },
            ],
            asns,
            { rowKey: (asn) => asn.name },
          ),
    );
  }

  watcher.run();
  return {
    node: section("Networks by AS", "What each AS announces in BGP, from RIPEstat, for WAF asn_rules and the XDP asn preset.", box),
    stop: () => watcher.stop(),
  };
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

function uploadSection(refresh, initial = "malicious") {
  const draft = { category: initial, file: null, xdp: false };
  const picker = el("input", {
    type: "file",
    accept: ".cidr,.txt",
    onchange: (event) => {
      [draft.file] = event.target.files;
    },
  });
  const xdpToggle = el("div", toggle(false, (value) => { draft.xdp = value; }, "Also block at L3 with XDP"));
  xdpToggle.hidden = !["geoip", "malicious", "asn"].includes(initial);

  return section(
    "Upload a list",
    "One IP, subnet or range (a.b.c.d-e.f.g.h) per line. Lines starting with # or ; are ignored. Uploading a name that exists replaces it.",
    el(
      "div.field-grid",
      field("File", picker),
      field("Kind of list", select(initial, CATEGORIES.map(([value, label]) => [value, label]), (value) => {
        draft.category = value;
        const noXdp = !["geoip", "malicious", "asn"].includes(value);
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
        toast(`Uploaded ${draft.file.name}. It goes to XDP once ${preset} is on under XDP filtering`, "warn");
      } else {
        toast(`Uploaded ${draft.file.name}`);
      }
      picker.value = "";
      draft.file = null;
      refresh(sets);
    }, { kind: "primary", name: "bx-upload" }),
  );
}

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
    "Create an IP set",
    "Name a list of IPv4 and IPv6 addresses, prefixes or ranges (a.b.c.d-e.f.g.h). Paste them or load a .txt or .csv file; every address in it is kept. Creating a name that exists replaces its content. Reference the set by name: under a domain's WAF rules, in Always allow or Always block as set:NAME, and with Block at L3 for XDP.",
    el(
      "div.field-grid",
      field("Set name", nameInput, "Letters, digits, dots, dashes and underscores."),
      field("Load a file", picker),
    ),
    field("Addresses", area),
    toggle(false, (value) => { draft.xdp = value; }, "Also block at L3 with XDP"),
    button("Create set", async () => {
      const name = draft.name.replace(/\.cidr$/i, "");
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) {
        toast("Give the set a name made of letters, digits, dots, dashes and underscores.", "bad");
        return;
      }
      const { kept, skipped } = addressLines(draft.text);
      if (kept.length === 0) {
        toast("No address, prefix or range found in the text.", "bad");
        return;
      }
      const sets = await api.uploadIpSet("malicious", `${name}.cidr`, `${kept.join("\n")}\n`, draft.xdp);
      toast(`Saved ${name} with ${kept.length} entr${kept.length === 1 ? "y" : "ies"}${skipped ? `, ${skipped} unreadable skipped` : ""}`);
      draft.text = "";
      area.value = "";
      refresh(sets);
    }, { kind: "primary", name: "bx-plus" }),
  );
}

const TABS = [
  ["asn", "ASN sets", ["asn"]],
  ["countries", "Countries", ["geoip"]],
  ["threats", "Bad networks", ["malicious"], (set) => Boolean(set.feed)],
  ["bots", "Known bots", ["bots"]],
  ["uptime", "Uptime monitors", ["uptime"]],
  ["proxies", "Trusted proxies", ["proxies"]],
  ["custom", "Your IP sets", ["malicious"], (set) => !set.feed],
  ["feeds", "Feeds & presets", []],
];

const TAB_NOTES = {
  threats: ["Threat feeds", "Lists of known bad networks, kept current from their URL. Add one from the presets, then choose what each domain does with it under WAF rules, Bad networks."],
  bots: ["Known bots", "Turn on Fake search crawlers under a domain's WAF rules to refuse a crawler User-Agent from outside these networks. Add Googlebot and Bingbot from the presets."],
  uptime: ["Uptime monitors", "Requests from these addresses are answered directly when a domain's uptime monitor option is on, so monitors never meet a challenge."],
  proxies: ["Trusted proxies", "Set by hand: upload the address list of your load balancer or CDN, then name the set under Settings, Listeners, Trusted proxies. It is never refreshed on a timer."],
  custom: ["Your IP sets", "Named lists you create once and attach to any number of domains: as a rule under WAF rules, as set:NAME in Always allow or Always block, or at L3 with XDP."],
};

function setsTable(sets, category, draw) {
  const inCategory = sets;
  if (inCategory.length === 0) return empty("Nothing loaded here yet");
  return table(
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
          set.xdp === null || set.xdp === undefined
            ? "Not applicable"
            : toggle(set.xdp, async (enabled) => {
                try {
                  draw(await api.setIpSetXdp(set.category, set.file, enabled));
                  const preset = PRESET_SWITCHES[set.category]?.[1];
                  if (enabled && set.preset_enabled === false) {
                    toast(`${set.name} goes to XDP once ${preset} is on under XDP filtering`, "warn");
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
  );
}

export async function render(root, [requested]) {
  const tab = TABS.find(([key]) => key === requested) ?? TABS[0];
  const [key, , categories, only = () => true] = tab;
  const lists = el("div");
  const tabBar = el("div");
  let sets = [];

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
    const [category, label, hint] = CATEGORIES.find(([value]) => value === categories[0]);
    const note = TAB_NOTES[key];
    lists.replaceChildren(
      section(
        note ? note[0] : "Set files",
        note ? note[1] : `${label}: ${hint}`,
        setsTable(sets.filter((set) => categories.includes(set.category) && only(set)), category, draw),
      ),
    );
  }

  const refreshSets = async () => {
    try {
      draw(await api.ipSets());
    } catch (err) {
      lists.replaceChildren(notice("bad", "IP sets could not be loaded", err.message));
    }
  };

  const sections = [];
  if (key === "feeds") sections.push(feedsSection(refreshSets));
  if (key === "countries") sections.push(countriesSection(refreshSets));
  if (key === "asn") sections.push(asnsSection(refreshSets));
  const uploadsHere = ["countries", "asn", "bots", "uptime", "proxies", "custom", "threats"].includes(key);
  const uploadCategory = { countries: "geoip", asn: "asn", bots: "bots", uptime: "uptime", proxies: "proxies", custom: "malicious", threats: "malicious" }[key];
  const feedLink = ["threats", "bots", "uptime"].includes(key)
    ? notice("info", "Kept current from a URL", "Feeds and their schedules are set under Feeds & presets.", el("a", { href: "#/ipsets/feeds" }, "Open feeds & presets"))
    : null;

  root.append(
    header("IP sets", "Named address lists that WAF rules and XDP use, and the feeds that keep them current."),
    tabBar,
    feedLink ?? "",
    ...sections.map((part) => part.node),
    key === "custom" ? customSetSection(draw) : "",
    lists,
    uploadsHere ? uploadSection(draw, uploadCategory) : "",
  );

  await refreshSets();
  return () => sections.forEach((part) => part.stop());
}
