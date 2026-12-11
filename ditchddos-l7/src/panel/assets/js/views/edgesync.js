import { api } from "../api.js";
import { el } from "../dom.js";
import { ago, duration } from "../format.js";
import { button, confirmDialog, field, infoDialog, linesInput, notice, section, statusDot, table, toast } from "../ui.js";
import { t } from "../i18n.js";

export const SCOPES = [
  ["domains", t("Domains")],
  ["domain_backends", t("Domain backends")],
  ["waf", t("WAF")],
  ["under_attack", t("Under Attack settings")],
  ["certificates", t("Certificates")],
  ["sets_custom", t("Own IP sets and lists")],
  ["sets_feeds", t("Feeds")],
  ["sets_geo_asn", t("Countries and networks by AS")],
  ["bans", t("Manual bans")],
  ["alerts", t("Notifications and reports")],
  ["xdp", t("XDP")],
  ["telemetry", t("Statistics database")],
];

// What each scope means in practice, under its name in the picker.
const SCOPE_HINTS = {
  domains: t("The domain list and everything about a domain that no other kind covers"),
  domain_backends: t("Where each domain sends its traffic; leave it out when the nodes reach the backends at other addresses"),
  waf: t("Each domain's rules and filters, scan protection, bot lists"),
  under_attack: t("When Under Attack mode turns on; the switch itself stays on each node"),
  certificates: t("Uploaded and Let's Encrypt certificates; the node then renews none of them itself"),
  sets_custom: t("IP lists you upload"),
  sets_feeds: t("Which feeds to fetch; each node fetches them itself"),
  sets_geo_asn: t("Country and AS selections"),
  bans: t("Addresses banned by hand, and threat reporting"),
  alerts: t("Where alerts go: Discord, ntfy, email"),
  xdp: t("Packet filter settings"),
  telemetry: t("Where statistics are written"),
};

const SCOPE_NAMES = Object.fromEntries(SCOPES);
export const scopeName = (scope) => SCOPE_NAMES[scope] ?? scope;

/** Checkboxes for the scopes in `chosen`, which is changed in place. */
export function scopePicker(chosen, label, onChange = () => {}) {
  return el(
    "fieldset.scope-picker",
    el("legend", label),
    SCOPES.map(([scope, name]) =>
      el(
        "label.checkbox",
        el("input", {
          type: "checkbox",
          checked: chosen.includes(scope),
          onchange: (event) => {
            const at = chosen.indexOf(scope);
            if (event.target.checked && at < 0) chosen.push(scope);
            if (!event.target.checked && at >= 0) chosen.splice(at, 1);
            onChange();
          },
        }),
        el("span", name, SCOPE_HINTS[scope] ? el("span.hint.scope-hint", SCOPE_HINTS[scope]) : ""),
      ),
    ),
  );
}

const STATES = {
  in_sync: ["good", t("In sync")],
  differs: ["warn", t("Differs")],
  held: ["warn", t("Waits for that node's operator")],
  excluded: ["idle", t("Refused by that node")],
  managed: ["good", t("Managed by the source")],
  changed_here: ["warn", t("Changed on this node")],
  waiting: ["idle", t("Not pushed yet")],
  local: ["idle", t("Kept on this node")],
};

export function scopeStates(rows) {
  return el(
    "div.scope-states",
    rows.map((row) => {
      const [kind, label] = STATES[row.state] ?? ["idle", row.state];
      return el("div", el("strong", scopeName(row.scope)), " ", statusDot(kind, label));
    }),
  );
}

export async function previewDialog(url) {
  try {
    const preview = await api.syncPreview(url);
    infoDialog(
      t("What {node} would receive", { node: url }),
      ...Object.entries(preview.scopes).map(([scope, value]) =>
        el("details", el("summary", scopeName(scope)), el("pre.mono", JSON.stringify(value, null, 2))),
      ),
    );
  } catch (err) {
    toast(err.message, "bad");
  }
}

function heldSection(held, reload) {
  const chosen = [...held.scopes];
  return el(
    "div",
    notice(
      "warn",
      t("A push from {source} waits for your review", { source: held.source }),
      t("Received {when}. These scopes changed on this node, or the node was promoted, so they were not overwritten.", { when: ago(held.received_unix) }),
    ),
    held.diff.map((part) =>
      el(
        "details",
        el("summary", t("{scope}: {n} changes", { scope: scopeName(part.scope), n: part.changes.length })),
        part.changes.length === 0
          ? el("p.hint", t("Nothing differs any more."))
          : table(
              [
                { title: t("Setting"), mono: true, cell: (change) => change.path },
                { title: t("Here"), mono: true, cell: (change) => JSON.stringify(change.before) },
                { title: t("From the source"), mono: true, cell: (change) => JSON.stringify(change.after) },
              ],
              part.changes,
              { rowKey: (change) => change.path },
            ),
      ),
    ),
    scopePicker(chosen, t("Take these scopes")),
    el(
      "div.row-actions",
      button(t("Take the chosen scopes"), async () => {
        await api.acceptHeldPush(chosen);
        toast(t("Took the chosen scopes from the source"));
        await reload();
      }, { kind: "primary", name: "bx-check" }),
      button(t("Discard the push"), async () => {
        await api.discardHeldPush();
        toast(t("Discarded the held push"));
        await reload();
      }, { kind: "danger", name: "bx-x" }),
    ),
  );
}

/** This node as the receiver of another edge's pushes. */
export function receiverSection(cluster, reload, ownDomains = []) {
  const body = el("div");
  const draft = {
    accepting: cluster.accept !== null && cluster.accept !== undefined,
    accept: [...(cluster.accept ?? [])],
    local_paths: [...(cluster.local_paths ?? [])],
  };

  async function draw() {
    let view;
    try {
      view = await api.syncState();
    } catch (err) {
      body.replaceChildren(notice("bad", t("The sync state could not be loaded"), err.message));
      return;
    }
    const silent = view.silent_secs;
    body.replaceChildren(
      view.source
        ? el("p", t("Pushed here by {source}, last {when}.", { source: view.source, when: ago(view.last_push_unix) }),
            silent !== null && silent > 300 ? [" ", statusDot("warn", t("Source unreachable for {time}", { time: duration(silent) }))] : "")
        : el("p.hint", t("No other edge has pushed to this node.")),
      view.promoted ? notice("info", t("This node was promoted"), t("Its synced settings are edited here, it runs ACME for its domains again, and every push waits for a review.")) : "",
      view.receiving ? scopeStates(view.scopes) : "",
      view.receiving && view.source
        ? el("p.hint", ownDomains.length
            ? t("This node's own domains, which the source never changes: {domains}", { domains: ownDomains.join(", ") })
            : t("Domains you add on this node stay its own: the source never changes or removes them."))
        : "",
      view.held ? heldSection(view.held, draw) : "",
      // A node that fetches takes its source's settings by that connection, not by an open API.
      cluster.fetches
        ? ""
        : el(
          "label.checkbox",
          el("input", { type: "checkbox", checked: draft.accepting, onchange: (event) => { draft.accepting = event.target.checked; } }),
          t("Take pushes from another edge (needs a restart and the cluster API with mutual TLS)"),
        ),
      scopePicker(draft.accept, t("Scopes this node takes")),
      field(t("Always kept on this node"), linesInput(draft.local_paths, (values) => { draft.local_paths = values; }, { class: "input mono", rows: 3, placeholder: "domains.*.mode.backends\ndomains[\"homelab.example\"].limits" }),
        t("Config paths, one per line, with * for any domain. They are never taken from a push.")),
      el(
        "div.row-actions",
        button(t("Save what this node takes"), async () => {
          await api.updateNodeSection("cluster", {
            worker_nodes: cluster.worker_nodes,
            api_bind: cluster.api_bind,
            sync_interval_secs: cluster.sync_interval_secs,
            tls: cluster.tls,
            peer_scopes: cluster.peer_scopes ?? {},
            accept: draft.accepting ? draft.accept : null,
            local_paths: draft.local_paths,
          });
          toast(t("Saved what this node takes"));
          await reload();
        }, { kind: "primary", name: "bx-save" }),
        view.source && !view.promoted
          ? button(t("Promote this node"), async () => {
              const sure = await confirmDialog({
                title: t("Promote this node?"),
                body: t("Do this when {source} is gone. Synced settings become editable here, and later pushes from it wait for your review.", { source: view.source }),
                action: t("Promote"),
              });
              if (!sure) return;
              await api.promoteNode(true);
              toast(t("This node was promoted"));
              await draw();
            }, { name: "bx-crown" })
          : "",
        view.promoted
          ? button(t("Give it back to the source"), async () => {
              await api.promoteNode(false);
              toast(t("The node takes pushes again"));
              await draw();
            }, { name: "bx-undo" })
          : "",
      ),
    );
  }
  draw();
  return section(
    t("Sync from another edge"),
    t("An edge with a panel of its own can take domains, WAF settings and certificates from another, while it keeps its own backends and whatever else you choose."),
    body,
  );
}
