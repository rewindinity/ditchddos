import { api } from "./api.js";
import { el } from "./dom.js";
import { ruleName } from "./explain.js";
import { ago } from "./format.js";
import { actionName } from "./ui.js";
import { t } from "./i18n.js";

const FEED_MS = 20_000;
const FEED_ROWS = 8;
const FEED_HOURS = 24;

// The newest requests that were not let through, for every domain or for one.
export function stoppedFeed(domain) {
  const list = el("ol.feed");
  const node = el(
    "section.panel.feed-panel",
    el(
      "div.panel-head.feed-head",
      el("h2", t("Recently stopped")),
      el("a.button.button-small", { href: domain ? `#/d/${encodeURIComponent(domain)}/logs` : "#/analytics/logs" }, t("See requests")),
    ),
    list,
  );
  let asked = 0;

  function row(entry) {
    const time = el("time", ago(entry.timestamp));
    return el(
      "li",
      { "data-action": entry.action_taken },
      el("strong", entry.matched_rule_id ? ruleName(entry.matched_rule_id) : actionName(entry.action_taken)),
      time,
      el("span.feed-path.mono", { title: entry.url_path }, `${entry.method} ${entry.url_path}`),
      el(
        "span.feed-who",
        el("a.mono", { href: `#/analytics/ip/${encodeURIComponent(entry.client_ip)}` }, entry.client_ip),
        entry.country_code && el("span", entry.country_code),
        !domain && el("span", entry.domain),
      ),
    );
  }

  return {
    node,
    // `recorded` tells whether request logs are kept at all.
    async refresh(recorded) {
      if (!recorded) {
        list.replaceChildren(el("li.hint", t("Needs request logs: set statistics to Full under Settings.")));
        return;
      }
      if (Date.now() - asked < FEED_MS) return;
      asked = Date.now();
      const filter = { action: "stopped", hours: FEED_HOURS, limit: FEED_ROWS, ...(domain ? { domain } : {}) };
      const page = await api.logs(filter).catch(() => null);
      if (!page) return;
      list.replaceChildren(...(page.rows.length === 0
        ? [el("li.hint", t("Nothing was stopped in the last 24 hours."))]
        : page.rows.map(row)));
    },
  };
}
