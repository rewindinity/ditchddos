import { api } from "../api.js";
import { el } from "../dom.js";
import { ago, count } from "../format.js";
import {
  button,
  confirmDialog,
  empty,
  field,
  formDialog,
  input,
  notice,
  pill,
  section,
  select,
  statusDot,
  table,
  textarea,
  toast,
} from "../ui.js";
import { historyDialog, pickReport, scheduleControls, statusCell } from "./ipsets.js";
import { t, tn } from "../i18n.js";

const BUILTIN_NOTES = {
  search_crawler: [t("Search crawlers"), t("Search engines and link previews. Fake ones are caught with the Known bots IP sets.")],
  seo: [t("SEO tools"), t("SEO and backlink crawlers such as AhrefsBot and SemrushBot.")],
  ai_crawler: [t("AI crawlers"), t("AI crawlers, assistants and data scrapers, from ai.robots.txt.")],
  malicious: [t("Malicious User-Agents"), t("Scanners, exploit tools and malware, from awesome-lists.")],
  uptime_monitor: [t("Uptime monitors"), t("Uptime and health check services. A User-Agent alone proves nothing, so prefer the Uptime monitors IP sets for letting them through.")],
  tool: [t("Command-line tools"), t("HTTP libraries and tools such as curl, axios, Go and python-requests.")],
  other_bot: [t("Other known crawlers"), t("Every other crawler Crawler-Detect knows. Passes until a rule names it.")],
};

const FORMATS = [
  ["auto", t("Guess from the file")],
  ["txt", t("Text, one entry per line")],
  ["csv", t("CSV table")],
  ["json", "JSON"],
];
const SYNTAXES = [
  ["auto", t("Automatic")],
  ["glob", t("Wildcards")],
  ["contains", t("Contained anywhere in the User-Agent")],
  ["exact", t("The whole User-Agent")],
  ["regex", t("Regular expressions")],
];
const NEW_CATEGORY = "__new";
const NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;

const categoryTitle = (name) => BUILTIN_NOTES[name]?.[0] ?? name;

function categoryCell(category) {
  return el(
    "div",
    el("strong", categoryTitle(category.name)),
    " ",
    el("code", category.name),
    " ",
    category.builtin ? pill("idle", t("Built-in")) : pill("good", t("Yours")),
    BUILTIN_NOTES[category.name] && el("div.hint", BUILTIN_NOTES[category.name][1]),
  );
}

function setsCell(category, refresh) {
  if (category.sets.length === 0) return el("span.hint", t("No set loaded"));
  return el(
    "ul.agent-sets",
    category.sets.map((set) => el(
      "li",
      el("span", set.builtin ? t("Built-in") : set.name),
      el("span.hint", tn(set.patterns, " · {n} pattern", " · {n} patterns")),
      set.source && el("span.hint", t(" · from source {source}", { source: set.source })),
      set.browser_matches > 0 && el("span.hint", tn(set.browser_matches, " · {n} left out for matching browsers", " · {n} left out for matching browsers")),
      set.invalid > 0 && el("span.hint", tn(set.invalid, " · {n} unreadable", " · {n} unreadable")),
      !set.builtin && !set.source && button("", async () => {
        const sure = await confirmDialog({
          title: t("Delete {name}?", { name: set.file }),
          body: t("Rules that name the category keep working with its other sets."),
          action: t("Delete set"),
        });
        if (!sure) return;
        const [setCategory, file] = set.file.split("/");
        refresh(await api.deleteAgentSet(setCategory, file));
        toast(t("Deleted {name}", { name: set.file }));
      }, { name: "bx-trash", title: t("Delete {name}", { name: set.file }), kind: "quiet" }),
    )),
  );
}

function categoriesSection(view, refresh) {
  return section(
    t("Categories"),
    t("Every pattern of every category is checked in one pass per request. A pattern that matches an ordinary browser is left out wherever it comes from. Built-in categories ship with DitchDDoS, and a set you add under the same name extends them."),
    view.categories.length === 0
      ? empty(t("No category loaded"))
      : table(
        [
          { title: t("Category"), cell: (category) => categoryCell(category) },
          { title: t("Patterns"), cell: (category) => count(category.patterns) },
          { title: t("Sets"), cell: (category) => setsCell(category, refresh) },
          {
            title: t("Used by"),
            cell: (category) => (category.used_by.length ? category.used_by.join(", ") : el("span.hint", category.own_field ? t("Its own row in every domain's WAF rules") : t("No rule yet"))),
          },
        ],
        view.categories,
        { rowKey: (category) => category.name },
      ),
  );
}

function testSection(view) {
  let agent = "";
  const result = el("div", { "aria-live": "polite" });
  const run = async () => {
    if (!agent.trim()) return;
    const { categories } = await api.testAgent(agent);
    const found = Object.entries(categories);
    result.replaceChildren(found.length === 0
      ? el("p.hint", t("No category matches this User-Agent."))
      : el("ul.agent-sets", found.map(([name, pattern]) => el("li", el("strong", categoryTitle(name)), " ", el("code", name), el("span.hint", ` · ${pattern}`)))));
  };
  return section(
    t("Test a User-Agent"),
    t("Shows each category it falls into and the first pattern that put it there."),
    el(
      "div.agent-test",
      input("", (value) => { agent = value; }, {
        class: "input mono",
        placeholder: "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
        "aria-label": t("User-Agent"),
        onkeydown: (event) => {
          if (event.key === "Enter") run().catch((err) => toast(err.message, "bad"));
        },
      }),
      button(t("Test"), run, { name: "bx-search" }),
    ),
    result,
  );
}

// A select of the known categories with a field for a new one.
function categoryPicker(view, initial, onChange) {
  const names = view.categories.map((category) => [category.name, `${categoryTitle(category.name)} (${category.name})`]);
  const custom = input("", (value) => onChange(value.trim()), { class: "input mono", placeholder: "partners", "aria-label": t("New category") });
  const holder = el("div", field(t("New category name"), custom, t("Lowercase letters, digits, - and _.")));
  holder.hidden = names.length > 0;
  const options = [...names, [NEW_CATEGORY, t("A new category…")]];
  const start = names.some(([name]) => name === initial) ? initial : names.length ? names[0][0] : NEW_CATEGORY;
  onChange(start === NEW_CATEGORY ? "" : start);
  return el(
    "div",
    field(t("Category"), select(start, options, (value) => {
      holder.hidden = value !== NEW_CATEGORY;
      onChange(value === NEW_CATEGORY ? custom.value.trim() : value);
    })),
    holder,
  );
}

function parsingFields(draft) {
  return el(
    "div",
    el(
      "div.field-grid",
      field(t("Format"), select(draft.format, FORMATS, (value) => { draft.format = value; })),
      field(t("Entries are"), select(draft.syntax, SYNTAXES, (value) => { draft.syntax = value; }),
        t("Automatic reads re: or /…/ as a regex and * as a wildcard; anything else must be contained. With wildcards, * stands for anything and the rest must match the whole User-Agent.")),
    ),
    el(
      "details",
      el("summary", t("Columns and filters")),
      field(t("Column or field"), input(draft.column ?? "", (value) => { draft.column = value.trim(); }, { class: "input mono", placeholder: "user_agent" }),
        t("A CSV header or column number, or a JSON field. Found by name when empty.")),
      el(
        "div.field-grid",
        field(t("Only keep rows whose column"), input(draft.keep_column ?? "", (value) => { draft.keep_column = value.trim(); }, { class: "input mono", placeholder: "metadata_fp_risk" })),
        field(t("holds one of"), input(draft.keep_values ?? "", (value) => { draft.keep_values = value; }, { class: "input mono", placeholder: "none, low" })),
      ),
    ),
  );
}

function uploadSection(view, refresh) {
  const draft = { category: "", name: "", text: "", file: null, format: "auto", syntax: "auto", column: "", keep_column: "", keep_values: "" };
  const preview = el("div.import-preview", { "aria-live": "polite" });
  const nameInput = input("", (value) => { draft.name = value.trim(); }, { class: "input mono", placeholder: "my-bots" });
  const area = textarea("", (value) => { draft.text = value; }, { rows: 6, class: "input mono", placeholder: "*BadBot*\ncurl/*\nre:^python-[a-z]+/" });
  const picker = el("input", {
    type: "file",
    accept: ".txt,.csv,.tsv,.json,text/plain,text/csv,application/json",
    onchange: (event) => {
      [draft.file] = event.target.files;
      if (draft.file && !draft.name) {
        draft.name = draft.file.name.replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9_-]/g, "-");
        nameInput.value = draft.name;
      }
    },
  });

  const content = () => draft.file ?? draft.text;
  const fileName = () => draft.file?.name ?? `${draft.name || "pasted"}.txt`;
  const options = (dryRun) => ({
    format: draft.format,
    syntax: draft.syntax,
    column: draft.column,
    keep_column: draft.keep_values ? draft.keep_column : "",
    keep_values: draft.keep_column ? draft.keep_values : "",
    dry_run: dryRun ? "true" : "",
  });
  const check = () => {
    if (!NAME.test(draft.category)) throw new Error(t("Choose a category, or name a new one in lowercase letters, digits, - and _."));
    if (!/^[A-Za-z0-9_-]+$/.test(draft.name)) throw new Error(t("Give the set a name made of letters, digits, dashes and underscores."));
    if (!draft.file && !draft.text.trim()) throw new Error(t("Choose a file or paste the patterns."));
  };

  return section(
    t("Add or replace a set"),
    t("Upload a list in text, CSV or JSON, or paste one. It is turned into one pattern per line before it is saved, and the same set name replaces what it held."),
    categoryPicker(view, "", (value) => { draft.category = value; }),
    el(
      "div.field-grid",
      field(t("Set name"), nameInput, t("Also the file name, under the category's folder.")),
      field(t("Load a file"), picker),
    ),
    field(t("Or paste the entries"), area),
    parsingFields(draft),
    preview,
    el(
      "div.agent-actions",
      button(t("Preview"), async () => {
        check();
        const report = await api.uploadAgentSet(draft.category, fileName(), content(), options(true));
        preview.replaceChildren(...[
          el("p.hint", t("{entries} patterns from the {column} column; {duplicates} repeated, {invalid} unreadable, {skipped} filtered out.", {
            entries: count(report.entries),
            column: report.column ?? "1",
            duplicates: count(report.duplicates),
            invalid: count(report.invalid),
            skipped: count(report.skipped),
          })),
          report.first_invalid && el("p.hint", t("First unreadable entry: {sample}", { sample: report.first_invalid })),
          report.browser_matches > 0 && notice("warn", tn(report.browser_matches, "{n} pattern matches ordinary browsers", "{n} patterns match ordinary browsers"), t("They are left out when the set loads: {patterns}", { patterns: report.browser_patterns.join(", ") })),
          el("pre.mono", report.sample.join("\n")),
        ].filter(Boolean));
      }, { name: "bx-show" }),
      button(t("Save set"), async () => {
        check();
        const view = await api.uploadAgentSet(draft.category, fileName(), content(), options(false));
        toast(t("Saved {name}", { name: `${draft.category}/${draft.name}` }));
        preview.replaceChildren();
        refresh(view);
      }, { kind: "primary", name: "bx-upload" }),
    ),
  );
}

function sourceDialog(view, existing, save) {
  const preset = existing?.preset ? view.presets.find((entry) => entry.name === existing.preset) : null;
  const draft = existing
    ? structuredClone(existing)
    : { name: "", category: "", url: "", format: "auto", syntax: "auto", schedule: { every: "24h" } };
  draft.format ??= preset?.format ?? "auto";
  draft.syntax ??= "auto";
  draft.keep_column = draft.keep?.column ?? "";
  draft.keep_values = (draft.keep?.values ?? []).join(", ");
  const fields = preset
    ? [el("p", t("Preset {name}: {url}", { name: preset.name, url: preset.url }))]
    : [
      field(t("Name"), input(draft.name, (value) => { draft.name = value.trim(); }, {
        required: true,
        class: "input mono",
        placeholder: "partner-bots",
        readonly: Boolean(existing),
      }), t("Also the file name, under the category's folder.")),
      categoryPicker(view, draft.category, (value) => { draft.category = value; }),
      field("URL", input(draft.url ?? "", (value) => { draft.url = value.trim(); }, {
        required: true,
        class: "input mono",
        placeholder: "https://example.com/agents.csv",
      }), t("HTTPS only.")),
      parsingFields(draft),
    ];
  formDialog({
    title: existing ? t("Edit {name}", { name: existing.name }) : t("Add a User-Agent source"),
    intro: t("Downloaded on its schedule, turned into one pattern per line, and refused when it holds too few patterns or shrank by half."),
    fields: [
      ...fields,
      scheduleControls(draft.schedule ?? (preset ? { every: preset.every } : null), (schedule) => { draft.schedule = schedule; }),
    ],
    submit: existing ? t("Save source") : t("Add source"),
    onSubmit: async () => {
      const source = { ...draft };
      if (source.keep_column && source.keep_values.trim()) {
        source.keep = { column: source.keep_column, values: source.keep_values.split(",").map((value) => value.trim()).filter(Boolean) };
      } else {
        delete source.keep;
      }
      delete source.keep_column;
      delete source.keep_values;
      for (const key of ["format", "syntax"]) if (source[key] === "auto") delete source[key];
      if (!source.column) delete source.column;
      if (preset && source.schedule?.every === preset.every) delete source.schedule;
      await save(source);
      toast(t("Saved {name}", { name: source.name }));
    },
  });
}

function sourcesSection(view, report, refresh) {
  const settings = view.settings ?? {};
  const sources = settings.sources ?? [];
  const states = new Map((report?.agents ?? []).map((source) => [source.name, source]));
  const save = async (next) => refresh(await api.saveAgentSources({ ...settings, sources: next }));
  const upsert = (source) => save([...sources.filter((other) => other.name !== source.name), source]);
  const configured = new Set(sources.map((source) => source.preset ?? source.name));

  const gallery = el(
    "div.preset-gallery",
    view.presets.map((preset) => el(
      "div.preset-card",
      el("strong", preset.name),
      el("p.hint", t("Extends {category}, from {host}", { category: categoryTitle(preset.category), host: new URL(preset.url).host })),
      configured.has(preset.name)
        ? statusDot("good", t("Added"))
        : button(t("Add"), async () => {
          await upsert({ name: preset.name, preset: preset.name });
          toast(t("Added {name}", { name: preset.name }));
        }, { name: "bx-plus" }),
    )),
  );

  const rows = sources.map((source) => ({ source, state: states.get(source.name) }));
  return section(
    t("Sources"),
    t("User-Agent lists downloaded on a schedule, on the nodes that fetch feeds. The presets are fresher copies of what the built-in sets were made from."),
    gallery,
    rows.length === 0
      ? empty(t("No source yet"), t("Add a preset above or a list of your own from a URL."))
      : table(
        [
          { title: t("Source"), cell: ({ source, state }) => el("div", el("strong", source.name), el("div.hint.mono", state?.file ?? "")) },
          { title: t("Status"), cell: ({ state }) => statusCell(state?.status, state?.state, state?.running) },
          { title: t("Patterns"), cell: ({ state }) => count(state?.state?.entries ?? 0) },
          { title: t("Last success"), cell: ({ state }) => (state?.state?.last_success ? ago(state.state.last_success) : t("Never")) },
          {
            title: "",
            cell: ({ source }) => el(
              "div.row-actions",
              button(t("Update now"), async () => {
                await api.updateFeed(source.name);
                toast(t("Updating {name}", { name: source.name }));
                refresh(await api.agents());
              }, { name: "bx-refresh", kind: "quiet" }),
              button("", async () => historyDialog(t("History of {name}", { name: source.name }), await api.feedHistory(source.name)), { name: "bx-history", title: t("History of {name}", { name: source.name }), kind: "quiet" }),
              button("", async () => sourceDialog(view, source, upsert), { name: "bx-edit", title: t("Edit {name}", { name: source.name }), kind: "quiet" }),
              button("", async () => {
                const sure = await confirmDialog({
                  title: t("Remove {name}?", { name: source.name }),
                  body: t("Its file stays until you delete it from its category."),
                  action: t("Remove source"),
                });
                if (sure) await save(sources.filter((other) => other.name !== source.name));
              }, { name: "bx-trash", title: t("Remove {name}", { name: source.name }), kind: "quiet" }),
            ),
          },
        ],
        rows,
        { rowKey: ({ source }) => source.name },
      ),
    button(t("Add a source from a URL"), async () => sourceDialog(view, null, upsert), { name: "bx-plus" }),
  );
}

/** The User-Agent sets tab of the IP sets page. */
export function agentsTab() {
  const node = el("div");
  let report = null;

  function draw(view) {
    node.replaceChildren(
      notice("info", t("Use them in WAF rules"), t("Built-in categories have their own rows under a domain's WAF rules, Automated threats. The others, yours included, are under Other User-Agent categories, and in advanced mode as the User-Agent set field.")),
      categoriesSection(view, draw),
      testSection(view),
      uploadSection(view, draw),
      sourcesSection(view, report, draw),
    );
  }

  (async () => {
    try {
      const [view, feeds] = await Promise.all([api.agents(), api.feeds().catch(() => null)]);
      report = pickReport(feeds?.nodes);
      draw(view);
    } catch (err) {
      node.replaceChildren(notice("bad", t("User-Agent sets could not be loaded"), err.message));
    }
  })();
  return { node, stop: () => {} };
}
