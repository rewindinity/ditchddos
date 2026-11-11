import { api } from "../../api.js";
import { el } from "../../dom.js";
import { bytes, count, duration } from "../../format.js";
import { button, empty, notice, panel, pill, searchInput, skeleton, table, toast } from "../../ui.js";
import { domainEditor } from "./common.js";
import { optimizationSection, purgeCacheDialog, uptimeSection } from "./sections.js";

const SEARCH_DELAY_MS = 300;

function purgeResult(nodes, what) {
  const failed = nodes.filter((node) => node.error);
  if (failed.length > 0) toast(`Not purged on ${failed.map((node) => node.node).join(", ")}`, "bad");
  else toast(`Purged ${what}`);
}

// What each node holds right now. Read on demand, as listing a large cache is not free.
function inspector(name) {
  const body = el("div");
  let search = "";
  let timer = null;

  async function load() {
    body.replaceChildren(skeleton(3));
    let data;
    try {
      data = await api.cacheEntries(name, search);
    } catch (err) {
      body.replaceChildren(notice("bad", "The cache could not be listed", err.message));
      return;
    }
    if (data.nodes.length === 0) {
      body.replaceChildren(empty("No node to ask", "This panel runs no WAF itself and has no workers yet."));
      return;
    }
    body.replaceChildren(
      ...data.nodes.map((node) => {
        if (node.error) return notice("warn", `${node.node} did not answer`, node.error);
        const { listing } = node;
        const heading = el(
          "div.table-tools",
          el("strong", node.node),
          el("span.hint", `${count(listing.matching)} objects, ${bytes(listing.bytes)}${listing.matching > listing.entries.length ? `, largest ${listing.entries.length} shown` : ""}`),
        );
        if (listing.entries.length === 0) return el("div", heading, el("p.hint", search ? "Nothing cached matches." : "Nothing cached for this domain."));
        const frame = table(
          [
            {
              title: "URL",
              cell: (entry) => el("div.domain-cell", el("span.mono", entry.uri), el("span.hint", entry.host)),
            },
            { title: "Tier", cell: (entry) => (entry.tier === "disk" ? pill("idle", "Disk") : pill("good", "Memory")) },
            { title: "Variant", cell: (entry) => (entry.variant === "gzip" ? "gzip" : "Plain") },
            { title: "Status", cell: (entry) => (entry.status ? String(entry.status) : "") },
            { title: "Size", cell: (entry) => bytes(entry.bytes) },
            { title: "Age", cell: (entry) => (entry.age_secs === null || entry.age_secs === undefined ? "" : duration(entry.age_secs)) },
            { title: "Fresh for", cell: (entry) => (entry.ttl_left_secs > 0 ? duration(entry.ttl_left_secs) : "Stale") },
            { title: "Tags", mono: true, cell: (entry) => entry.tags.join(", ") },
            {
              title: "",
              cell: (entry) => button("Purge", async () => {
                const nodes = await api.purgeCache(name, { urls: [`https://${entry.host}${entry.uri}`] });
                purgeResult(nodes, entry.uri);
                await load();
              }, { name: "bx-trash" }),
            },
          ],
          listing.entries,
          { rowKey: (entry) => `${entry.host}${entry.uri}${entry.variant}` },
        );
        frame.classList.add("table-sticky");
        return el("div", heading, frame);
      }),
    );
  }

  return {
    load,
    node: panel(
    "Cached items",
    "What each node holds for this domain now, largest first. Purging one URL removes every variant of it on every node.",
    el(
      "div.table-tools",
      searchInput("", (value) => {
        search = value;
        clearTimeout(timer);
        timer = setTimeout(load, SEARCH_DELAY_MS);
      }, "Filter by path"),
      el(
        "div.table-tools-end",
        button("Refresh", load, { name: "bx-refresh" }),
        button("Purge…", async () => purgeCacheDialog(name), { name: "bx-filter-alt" }),
        button("Purge everything", async () => {
          const nodes = await api.purgeCache(name);
          purgeResult(nodes, `everything for ${name}`);
          await load();
        }, { kind: "danger", name: "bx-trash" }),
      ),
    ),
    body,
    ),
  };
}

export async function render(root, { domain: name }) {
  const items = inspector(name);
  const cleanup = await domainEditor(root, name, {
    view: "cache",
    title: "Cache & uptime",
    intro: "What is cached and for how long, and how uptime monitors are answered without reaching the backend.",
    build: (view, touch) => [
      optimizationSection(view, touch),
      uptimeSection(view.domain, touch),
    ],
  });
  if (cleanup) {
    root.insertBefore(items.node, root.querySelector(".save-bar"));
    items.load();
  }
  return cleanup;
}
