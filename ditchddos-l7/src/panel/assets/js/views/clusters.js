import { ApiError, api } from "../api.js";
import { el } from "../dom.js";
import { ago, dateTime } from "../format.js";
import {
  button, confirmDialog, copyButton, durationInput,
  empty, field, formDialog, header, infoDialog, input, notice,
  numberInput, paneTabs, panel, pill, searchInput, section, segmented, select, skeleton, table, toast, toggle,
} from "../ui.js";
import { t } from "../i18n.js";
import { SCOPES, previewDialog, receiverSection, scopeName, scopePicker, scopeStates } from "./edgesync.js";
import { loadNodeNames, nodeName } from "../nodes.js";

export const DOMAIN_SCOPES = ["domains", "domain_backends", "waf", "under_attack", "certificates"];

const STEPS = {
  settings: () => t("Settings"),
  tunnel: () => t("Connection from the node"),
  address: () => t("Address"),
  connect: () => t("Connection"),
  tls: () => t("Certificates"),
  api: () => t("API key"),
  version: () => t("Release"),
  receiving: () => t("Receiving"),
};
const STEP_PILLS = { ok: "good", warning: "warn", failed: "bad", skipped: "idle" };

const LISTS = ["sets_custom", "sets_feeds", "sets_geo_asn"];
const PRESETS = [
  ["standby", () => t("Full standby: everything"), () => SCOPES.map(([scope]) => scope)],
  ["sites", () => t("Sites without backends: each node keeps its own backend addresses"), () => ["domains", "waf", "under_attack", "certificates", ...LISTS, "bans"]],
  ["protection", () => t("Protection only: rules, lists and bans for the domains both nodes have"), () => ["waf", "under_attack", ...LISTS, "bans"]],
];

function presetOf(scopes) {
  const key = [...scopes].sort().join(",");
  return PRESETS.find(([, , list]) => [...list()].sort().join(",") === key)?.[0] ?? "custom";
}

// What saving `next` changes on the node, against what it gets now, as lines for the operator.
function impact(node, next, domains) {
  const getsDomains = (scopes) => !scopes || scopes.includes("domains");
  const listed = (scopes, chosen) => (getsDomains(scopes) ? new Set(scopes ? (chosen ?? domains) : domains) : new Set());
  const before = listed(node.scopes, node.domains);
  const after = listed(next.scopes, next.domains);
  const added = [...after].filter((name) => !before.has(name));
  const removed = [...before].filter((name) => !after.has(name));
  const scopesBefore = new Set(node.scopes ?? SCOPES.map(([scope]) => scope));
  const scopesAfter = new Set(next.scopes ?? SCOPES.map(([scope]) => scope));
  const gained = [...scopesAfter].filter((scope) => !scopesBefore.has(scope));
  const lost = [...scopesBefore].filter((scope) => !scopesAfter.has(scope));
  const own = (map) => JSON.stringify(Object.entries(map ?? {}).sort());
  const ownChanged = Object.keys({ ...(node.domain_scopes ?? {}), ...(next.domain_scopes ?? {}) })
    .filter((name) => own({ [name]: node.domain_scopes?.[name] }) !== own({ [name]: next.domain_scopes?.[name] }));
  const lines = [];
  if (added.length) lines.push(t("Starts getting: {domains}", { domains: added.join(", ") }));
  if (removed.length) lines.push(t("Removed there, if they came from here: {domains}", { domains: removed.join(", ") }));
  if (gained.length) lines.push(t("Starts getting: {scopes}", { scopes: gained.map(scopeName).join(", ") }));
  if (lost.length) lines.push(t("No longer gets, and keeps as it is: {scopes}", { scopes: lost.map(scopeName).join(", ") }));
  if (ownChanged.length) lines.push(t("Settings of their own change for: {domains}", { domains: ownChanged.join(", ") }));
  return { lines, removes: removed.length > 0 };
}

async function checkDialog(node) {
  const result = await api.checkClusterNode(node.url);
  infoDialog(
    t("Connection to {node}", { node: node.name ?? node.url }),
    el(
      "ul.check-steps",
      result.steps.map((step) => el(
        "li",
        pill(STEP_PILLS[step.state] ?? "idle", STEPS[step.step]?.() ?? step.step),
        el("span", step.detail),
      )),
    ),
    result.steps.every((step) => step.state !== "failed")
      ? el("p.hint", t("This node reaches it and it takes this node's key."))
      : el("p.hint", t("The first failed step is what to fix; the steps after it were not tried.")),
  );
}

function nodeState(status) {
  if (!status) return pill("idle", t("Not synced yet"));
  if (!status.reachable) return pill("bad", t("Unreachable"));
  if (status.refused?.length) return pill("warn", t("Partly synced"));
  return status.in_sync ? pill("good", t("In sync")) : pill("warn", t("Out of sync"));
}

function summary(node) {
  if (!node.scopes) return t("The whole configuration (outdated)");
  const what = node.scopes.length === SCOPES.length
    ? t("Every kind of setting")
    : node.scopes.map(scopeName).join(", ");
  const where = node.domains ? t("Chosen domains: {n}", { n: node.domains.length }) : t("every domain");
  const own = Object.keys(node.domain_scopes ?? {}).length;
  return [what, where, own ? t("With settings of their own: {n}", { n: own }) : ""].filter(Boolean).join(" · ");
}

function commandDialog(result) {
  infoDialog(
    t("Join {node}", { node: result.url }),
    el("p", t("1. On the other server, paste this command:")),
    el("pre.mono.command", result.command),
    copyButton(result.command),
    el("p", t("2. Then restart the service there:")),
    el("pre.mono.command", result.restart),
    copyButton(result.restart),
    result.fetches
      ? el("p.hint", t("The node connects to {url}. Let it through to port {port} on this node; the node itself needs no open port.", { url: result.source_url, port: result.port }))
      : el("p.hint", t("This node reaches it at {url}. Let this node through to port {port} there.", { url: result.url, port: result.port })),
    notice("warn", t("Keep the command to yourself"), t("It holds the cluster key and the node's private key, and works for 24 hours. Issue a new one whenever you need it.")),
  );
}

async function issueCommand(body) {
  try {
    return await api.addClusterNode(body);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 409) throw err;
    const sure = await confirmDialog({
      title: t("Let the panel manage the cluster certificates?"),
      body: t("This node uses cluster certificates of your own. The panel can join nodes only with a CA it keeps. Nodes that trust only your old CA have to join again."),
      action: t("Switch and continue"),
      danger: false,
    });
    if (!sure) throw err;
    return api.addClusterNode({ ...body, replace_certificates: true });
  }
}

function addNode(overview, reload) {
  const draft = {
    mode: "push",
    address: "",
    port: 9443,
    name: "",
    source: overview.pull_listener?.address ?? location.hostname,
    sourcePort: overview.pull_port ?? 9443,
  };
  const pushFields = el(
    "div.stack",
    field(t("Address of the node"), input("", (value) => { draft.address = value; }, { class: "input mono", placeholder: "10.0.0.2" }),
      t("How this node reaches it: an IP address or a host name.")),
    field(t("Cluster API port"), numberInput(draft.port, (value) => { draft.port = value; }, { min: 1, max: 65535 })),
  );
  const pullFields = el(
    "div.stack",
    field(t("Address of this node"), input(draft.source, (value) => { draft.source = value; }, { class: "input mono", placeholder: "203.0.113.5" }),
      t("How the other node reaches this one: an IP address or a host name.")),
    field(t("Port on this node"), numberInput(draft.sourcePort, (value) => { draft.sourcePort = value; }, { min: 1, max: 65535 }),
      overview.pull_listener ? t("Nodes that fetch already connect here; every one uses the same address and port.") : t("This node starts listening on it; the firewall keeps it open.")),
  );
  const nameHint = el("p.hint");
  const nameField = field(t("Name"), input("", (value) => { draft.name = value; }, { class: "input", maxlength: 64, placeholder: "backup-de" }));
  nameField.append(nameHint);
  const how = el("p.hint");
  const show = () => {
    const pull = draft.mode === "pull";
    pushFields.hidden = pull;
    pullFields.hidden = !pull;
    nameHint.textContent = pull ? t("Required: the node is known by it, as it has no address here.") : t("Shown here instead of the address.");
    how.textContent = pull
      ? t("The node connects to this one and keeps the connection open; this node sends over it. Use it when the node has no public address, sits behind NAT, or should open no port.")
      : t("This node connects to the node's cluster API. The node needs a port this node can reach.");
  };
  show();
  formDialog({
    title: t("Add a node"),
    intro: t("The panel issues a command for it. Paste it on the other server and restart the service there; it then takes the settings you choose from this node, and keeps its own domains."),
    fields: [
      field(t("How they connect"), segmented(draft.mode, [
        ["push", t("This node sends to it")],
        ["pull", t("It fetches from this node")],
      ], (value) => { draft.mode = value; show(); }, t("How they connect"))),
      how,
      pushFields,
      pullFields,
      nameField,
    ],
    submit: t("Issue the command"),
    onSubmit: async () => {
      const pull = draft.mode === "pull";
      if (pull && !draft.name.trim()) throw new Error(t("Give the node a name."));
      if (pull && !draft.source.trim()) throw new Error(t("Enter the address the node reaches this one at."));
      if (!pull && !draft.address.trim()) throw new Error(t("Enter the node's address."));
      const body = pull
        ? { fetches: true, address: "", name: draft.name, source_address: draft.source, source_port: draft.sourcePort || undefined }
        : { address: draft.address, port: draft.port || undefined, name: draft.name || undefined };
      const result = await issueCommand(body);
      await reload();
      commandDialog(result);
    },
  });
}

function checkboxes(values, chosen, nameOf, onChange = () => {}) {
  return values.map((value) =>
    el(
      "label.checkbox",
      el("input", {
        type: "checkbox",
        checked: chosen.includes(value),
        onchange: (event) => {
          const at = chosen.indexOf(value);
          if (event.target.checked && at < 0) chosen.push(value);
          if (!event.target.checked && at >= 0) chosen.splice(at, 1);
          onChange();
        },
      }),
      nameOf(value),
    ),
  );
}

// What `node` is sent for `domain` when that differs from what it gets for every domain: only
// those cells say it, so that the table stays narrow.
function domainShare(draft, domain) {
  const own = draft.own[domain];
  if (own) return own.map(scopeName).join(", ") || t("Nothing");
  return DOMAIN_SCOPES.some((scope) => draft.scopes.includes(scope)) ? "" : t("No domain settings");
}

const lower = (name) => name.toLowerCase();

// Unsaved choices per node, shared by the domain table and the node editor so both always show
// the same thing. Kept across redraws of the page, dropped when it is opened again.
const drafts = new Map();

function draftOf(node, domains) {
  if (!drafts.has(node.url)) {
    drafts.set(node.url, {
      whole: !node.scopes,
      scopes: [...(node.scopes ?? SCOPES.map(([scope]) => scope))],
      everyDomain: !node.domains,
      domains: new Set(node.domains ?? domains),
      own: structuredClone(node.domain_scopes ?? {}),
    });
  }
  return drafts.get(node.url);
}

// A domain kept here goes into a node's list only if it was there already, so that letting the
// nodes have it again later does not send it to nodes nobody ticked it for.
function nextOf(node, draft, domains, local = []) {
  if (draft.whole) return { url: node.url, name: node.name ?? null, scopes: null, domains: null, domain_scopes: {} };
  const known = (name) => (domains.includes(name) && !local.includes(name)) || node.domains?.includes(name);
  const chosen = draft.everyDomain ? null : [...draft.domains].filter(known);
  const own = Object.fromEntries(Object.entries(draft.own).filter(([name]) => !chosen || chosen.includes(name)));
  return { url: node.url, name: node.name ?? null, scopes: [...draft.scopes], domains: chosen, domain_scopes: own };
}

function sameProfile(node, next) {
  const sorted = (list) => (list ? [...list].sort() : null);
  const key = (profile) => JSON.stringify([
    sorted(profile.scopes),
    sorted(profile.domains),
    Object.entries(profile.domain_scopes ?? {}).map(([name, scopes]) => [name, sorted(scopes)]).sort(),
  ]);
  return key(node) === key(next);
}

function pendingChanges(overview, only = null) {
  return overview.nodes
    .filter((node) => drafts.has(node.url) && (!only || node.url === only))
    .map((node) => ({ node, domains: overview.domains, next: nextOf(node, drafts.get(node.url), overview.domains, overview.local_domains ?? []) }))
    .filter(({ node, next }) => !sameProfile(node, next));
}

function announceUnsaved(overview) {
  window.dispatchEvent(new CustomEvent("dirty", { detail: pendingChanges(overview).length > 0 }));
}

// The domains the node should have by what is saved, lower-cased, or null when it takes no
// domains from here and only their settings.
function savedDomains(node, overview) {
  const local = new Set((overview.local_domains ?? []).map(lower));
  const shared = overview.domains.map(lower).filter((name) => !local.has(name));
  if (!node.scopes) return shared;
  if (!node.scopes.includes("domains")) return null;
  if (!node.domains) return shared;
  const chosen = new Set(node.domains.map(lower));
  return shared.filter((name) => chosen.has(name));
}

// Both lists as sets, once per node object: the table asks for every cell.
const presenceSets = new WeakMap();

// Whether the node already has the domain as saved, from what it took at its last full sync.
function presence(node, overview, domain) {
  if (!presenceSets.has(node)) {
    const synced = node.status?.synced_domains;
    const saved = savedDomains(node, overview);
    presenceSets.set(node, synced && saved ? { synced: new Set(synced), saved: new Set(saved) } : null);
  }
  const sets = presenceSets.get(node);
  if (!sets) return "";
  const should = sets.saved.has(lower(domain));
  const has = sets.synced.has(lower(domain));
  if (should && !has) return pill("warn", t("Not there yet"));
  if (!should && has) return pill("warn", t("Still there"));
  return "";
}

// Saves several nodes' choices after one confirmation that lists what changes on each.
async function saveNodes(changes, reload) {
  if (changes.length === 0) {
    toast(t("Nothing to save"));
    return;
  }
  let removes = false;
  const items = changes.map(({ node, next, domains }) => {
    const result = impact(node, next, domains);
    removes ||= result.removes;
    return el(
      "li",
      el("strong", node.name ?? node.url),
      result.lines.length ? el("ul", result.lines.map((line) => el("li", line))) : el("span.hint", ` ${t("Nothing changes for this node.")}`),
    );
  });
  const sure = await confirmDialog({
    title: changes.length === 1
      ? t("Save what {node} gets?", { node: changes[0].node.name ?? changes[0].node.url })
      : t("Save what {count} nodes get?", { count: changes.length }),
    body: el("ul", items),
    action: t("Save"),
    danger: removes,
  });
  if (!sure) return;
  for (const { node, next } of changes) {
    await api.updateClusterNode(next);
    drafts.delete(node.url);
    toast(t("Saved what {node} gets", { node: node.name ?? node.url }));
  }
  await reload();
}

function nodeEditor(node, overview, reload, changed) {
  const domains = overview.domains;
  const local = new Set(overview.local_domains ?? []);
  const draft = draftOf(node, domains);
  const body = el("div.cluster-editor");
  const touched = () => {
    draw();
    changed();
  };

  const domainTable = () => {
    if (domains.length === 0) return empty(t("No domains"));
    const getsIt = (domain) => draft.everyDomain || draft.domains.has(domain);
    return table([
      { title: t("Domain"), cell: (domain) => el("strong.mono", domain) },
      {
        title: t("Gets it"),
        cell: (domain) => {
          if (local.has(domain)) return pill("idle", t("this node only"));
          return el(
            "div.matrix-cell",
            el("input", {
              type: "checkbox",
              "aria-label": t("{node} gets {domain}", { node: node.name ?? node.url, domain }),
              checked: getsIt(domain),
              onchange: (event) => {
                if (draft.everyDomain) {
                  draft.everyDomain = false;
                  draft.domains = new Set(domains);
                }
                if (event.target.checked) draft.domains.add(domain);
                else draft.domains.delete(domain);
                touched();
              },
            }),
            presence(node, overview, domain),
          );
        },
      },
      {
        title: t("What of it"),
        cell: (domain) => {
          if (local.has(domain) || !getsIt(domain)) return el("span.hint", "—");
          const own = draft.own[domain];
          return el(
            "div.stack-tight",
            select(own ? "own" : "node", [
              ["node", t("What the node gets for every domain")],
              ["own", t("Only chosen settings")],
            ], (value) => {
              if (value === "own") draft.own[domain] = DOMAIN_SCOPES.filter((scope) => draft.scopes.includes(scope));
              else delete draft.own[domain];
              touched();
            }, { "aria-label": t("What {node} gets of {domain}", { node: node.name ?? node.url, domain }) }),
            own ? el("div.scope-picker", checkboxes(DOMAIN_SCOPES, own, scopeName, changed)) : "",
          );
        },
      },
    ], domains, { rowKey: (domain) => domain });
  };

  function draw() {
    body.replaceChildren(
      // Only a node that still gets the whole configuration sees that choice, to leave it.
      node.scopes ? "" : segmented(draft.whole ? "whole" : "chosen", [
        ["chosen", t("Chosen settings")],
        ["whole", t("The whole configuration (outdated)")],
      ], (value) => { draft.whole = value === "whole"; touched(); }, t("What it gets")),
      ...(draft.whole
        ? [notice("warn", t("Outdated way of syncing"), t("The node takes everything shared and keeps no domains of its own, and a later release drops this. Choose settings instead: with every kind ticked it gets the same."))]
        : [
            el("h3.subhead", t("Data it gets")),
            field(t("Profile"), segmented(presetOf(draft.scopes), [
              ...PRESETS.map(([key, label]) => [key, label()]),
              ["custom", t("Chosen by hand")],
            ], (value) => {
              const preset = PRESETS.find(([key]) => key === value);
              if (preset) draft.scopes.splice(0, draft.scopes.length, ...preset[2]());
              touched();
            }, t("Profile"))),
            scopePicker(draft.scopes, t("Kinds of settings"), touched),
            el("h3.subhead", t("Domains it gets")),
            field(t("Domains added later"), segmented(draft.everyDomain ? "every" : "chosen", [
              ["every", t("Sent to it as well")],
              ["chosen", t("Only the ticked ones")],
            ], (value) => {
              draft.everyDomain = value === "every";
              if (draft.everyDomain) draft.domains = new Set(domains);
              touched();
            }, t("Domains added later"))),
            domainTable(),
            el("p.hint", t("A domain it took from here and no longer gets is removed there. Its own domains stay.")),
            el("p.hint", t("A domain the node already has takes its settings from here; a domain only the node has is left as it is.")),
          ]),
      el(
        "div.row-actions",
        button(t("Save"), () => saveNodes(pendingChanges(overview, node.url), reload), { kind: "primary", name: "bx-save" }),
      ),
    );
  }
  draw();
  return { node: body, draw };
}

let matrixFilter = "";

// Every domain against every node: who gets which domain, and which stay here. Ticks are saved
// together; "this node only" is saved at once, as it applies to every node.
function domainMatrix(overview, reload, changed) {
  const { nodes, domains } = overview;
  const local = new Set(overview.local_domains ?? []);
  const whole = (node) => drafts.get(node.url)?.whole ?? !node.scopes;
  const slot = el("div");
  const ALL = Symbol("all");
  const FOOT = Symbol("later");

  const touched = () => {
    draw();
    changed();
  };
  const shown = () => domains.filter((domain) => lower(domain).includes(lower(matrixFilter.trim())));
  const gets = (node, domain) => {
    const draft = draftOf(node, domains);
    return draft.everyDomain || draft.domains.has(domain);
  };
  const setGets = (node, domain, on) => {
    const draft = draftOf(node, domains);
    if (draft.everyDomain) {
      draft.everyDomain = false;
      draft.domains = new Set(domains);
    }
    if (on) draft.domains.add(domain);
    else draft.domains.delete(domain);
  };
  // A box for several cells at once: ticked when all are, half-ticked when some are.
  const groupBox = (label, cells, apply) => {
    const ticked = cells.filter(Boolean).length;
    const box = el("input", {
      type: "checkbox",
      "aria-label": label,
      checked: cells.length > 0 && ticked === cells.length,
      disabled: cells.length === 0,
      onchange: (event) => {
        apply(event.target.checked);
        touched();
      },
    });
    box.indeterminate = ticked > 0 && ticked < cells.length;
    return box;
  };

  const cell = (node, domain) => {
    const label = node.name ?? node.url;
    if (domain === ALL) {
      if (whole(node)) return "";
      const list = shown().filter((name) => !local.has(name));
      return groupBox(t("{node} gets every domain shown", { node: label }), list.map((name) => gets(node, name)), (on) => {
        for (const name of list) setGets(node, name, on);
      });
    }
    if (domain === FOOT) {
      if (whole(node)) return el("span.hint", t("Every domain"));
      const draft = draftOf(node, domains);
      return el("div.matrix-later", select(draft.everyDomain ? "every" : "chosen", [["every", t("Sent to it as well")], ["chosen", t("Only the ticked ones")]], (value) => {
        draft.everyDomain = value === "every";
        if (draft.everyDomain) draft.domains = new Set(domains);
        touched();
      }, { "aria-label": t("Domains added later for {node}", { node: label }) }));
    }
    if (local.has(domain)) return el("span.hint", "—");
    if (whole(node)) return el("div.matrix-cell", el("span.hint", t("Whole configuration")), presence(node, overview, domain));
    const draft = draftOf(node, domains);
    const ticked = gets(node, domain);
    return el(
      "div.matrix-cell",
      el(
        "label.checkbox",
        el("input", {
          type: "checkbox",
          "aria-label": t("{node} gets {domain}", { node: label, domain }),
          checked: ticked,
          onchange: (event) => {
            setGets(node, domain, event.target.checked);
            touched();
          },
        }),
        ticked && domainShare(draft, domain) ? el("span.hint", domainShare(draft, domain)) : "",
      ),
      presence(node, overview, domain),
    );
  };

  const choosing = nodes.filter((node) => !whole(node));
  const everyNode = (domain) => {
    if (domain === ALL || domain === FOOT) return "";
    if (local.has(domain)) return el("span.hint", "—");
    return groupBox(t("Every node gets {domain}", { domain }), choosing.map((node) => gets(node, domain)), (on) => {
      for (const node of choosing) setGets(node, domain, on);
    });
  };

  function draw() {
    const pending = pendingChanges(overview).length;
    const rows = shown();
    const marked = nodes.some((node) => domains.some((domain) => presence(node, overview, domain)));
    slot.replaceChildren(
      domains.length === 0
        ? empty(t("No domains"), t("Add a domain first; then choose here which nodes get it."))
        : table([
          {
            title: t("Domain"),
            cell: (domain) => {
              if (domain === FOOT) return el("em", t("Domains added later"));
              if (domain === ALL) return el("em", matrixFilter.trim() ? t("Every domain shown") : t("Every domain"));
              return el("strong.mono", domain);
            },
          },
          {
            title: t("This node only"),
            cell: (domain) => (typeof domain === "symbol" ? "" : toggle(local.has(domain), async (value) => {
              await api.setLocalDomain(domain, value);
              toast(value ? t("{domain} stays on this node only", { domain }) : t("The nodes get {domain} again", { domain }));
              await reload();
            }, t("Keep {domain} on this node only", { domain }), null, { hideLabel: true })),
          },
          ...(choosing.length > 1 ? [{ title: t("Every node"), cell: everyNode }] : []),
          ...nodes.map((node) => ({ title: node.name ?? node.url, cell: (domain) => cell(node, domain) })),
        ], [ALL, ...rows, FOOT], { rowKey: (domain) => (domain === FOOT ? "later" : domain === ALL ? "all" : domain) }),
      rows.length === 0 && domains.length ? el("p.hint", t("No domain matches.")) : "",
      marked ? el("p.hint", t("Not there yet: saved, and the node gets it at its next sync. Still there: the node removes it at its next sync.")) : "",
      el(
        "div.row-actions",
        pending ? el("span.hint", t("Nodes with unsaved changes: {count}", { count: pending })) : "",
        pending
          ? button(t("Discard"), () => {
            drafts.clear();
            touched();
          }, { kind: "plain" })
          : "",
        button(t("Save domain choices"), () => saveNodes(pendingChanges(overview), reload), { kind: "primary", name: "bx-save" }),
      ),
    );
  }
  draw();
  const filter = domains.length > 6
    ? searchInput(matrixFilter, (value) => {
      matrixFilter = value;
      draw();
    }, t("Filter domains"))
    : "";
  return { node: el("div.matrix-frame", filter, slot), draw };
}

let chosenNode = null;

function syncSections(overview, reload, focus) {
  const { nodes } = overview;
  if (nodes.length === 0) {
    return section(
      t("Synchronization"),
      t("Choose which data and which domains each node gets."),
      empty(t("No nodes yet"), t("Add a node to get the command that joins it."), button(t("Add a node"), () => addNode(overview, reload), { kind: "primary", name: "bx-plus" })),
    );
  }
  if (!nodes.some((node) => node.url === chosenNode)) chosenNode = nodes[0].url;
  const node = nodes.find((one) => one.url === chosenNode);
  const picker = nodes.length > 1
    ? field(t("Node"), select(chosenNode, nodes.map((one) => [one.url, one.name ?? one.url]), (value) => {
      chosenNode = value;
      focus();
    }))
    : "";
  let matrix = null;
  let editor = null;
  const changed = (from) => () => {
    if (from !== matrix) matrix?.draw();
    if (from !== editor) editor?.draw();
    announceUnsaved(overview);
  };
  matrix = domainMatrix(overview, reload, () => changed(matrix)());
  editor = nodeEditor(node, overview, reload, () => changed(editor)());
  return [
    section(
      t("Domains on each node"),
      t("Tick which nodes get each domain. A domain kept on this node only goes to none of them, and the nodes' own domains are never touched."),
      matrix.node,
    ),
    section(
      t("What a node gets"),
      t("The kinds of data a node gets, and for single domains only some of them, such as WAF and certificates without the backends."),
      picker,
      el(
        "div.cluster-node-head",
        el("h3", node.name ?? node.url),
        nodeState(node.status),
        button(t("Sync now"), () => syncNodeDialog(node, overview, reload), { kind: "quiet", name: "bx-refresh" }),
      ),
      editor.node,
    ),
  ];
}

// Shows what the node would take and runs a round for it alone, waiting for where it ends up.
async function syncNodeDialog(node, overview, reload) {
  const label = node.name ?? node.url;
  const status = node.status;
  const lines = [];
  const saved = savedDomains(node, overview);
  const synced = status?.synced_domains;
  if (saved && synced) {
    const coming = saved.filter((name) => !synced.includes(name));
    const going = synced.filter((name) => !saved.includes(name));
    if (coming.length) lines.push(t("Starts getting: {domains}", { domains: coming.join(", ") }));
    if (going.length) lines.push(t("Removed there, if they came from here: {domains}", { domains: going.join(", ") }));
  }
  const differs = (status?.scopes ?? []).filter((one) => one.state === "differs").map((one) => scopeName(one.scope));
  const held = (status?.scopes ?? []).filter((one) => one.state === "held").map((one) => scopeName(one.scope));
  if (differs.length) lines.push(t("Differs there and is sent again: {scopes}", { scopes: differs.join(", ") }));
  if (held.length) lines.push(t("Waits for its operator, and stays so: {scopes}", { scopes: held.join(", ") }));
  if (!status) lines.push(t("It has not synced yet, so it gets everything chosen for it."));
  else if (!lines.length) lines.push(status.in_sync ? t("It is in sync: the round only checks that nothing changed.") : t("Out of sync: the round sends what differs there."));

  let preview = "";
  if (node.scopes) {
    try {
      const result = await api.syncPreview(node.url);
      preview = el(
        "div",
        el("p.hint", t("What it receives, secrets hidden:")),
        ...Object.entries(result.scopes).map(([scope, value]) =>
          el("details", el("summary", scopeName(scope)), el("pre.mono", JSON.stringify(value, null, 2))),
        ),
      );
    } catch {
      preview = "";
    }
  }
  const unsaved = pendingChanges(overview, node.url).length > 0;
  const sure = await confirmDialog({
    title: t("Sync {node} now?", { node: label }),
    body: el(
      "div",
      unsaved ? notice("warn", t("Unsaved choices"), t("What you changed for this node and have not saved is not sent.")) : "",
      el("ul", lines.map((line) => el("li", line))),
      preview,
    ),
    action: t("Sync now"),
    danger: false,
  });
  if (!sure) return;
  toast(t("Syncing {node}…", { node: label }));
  try {
    const after = await api.clusterSyncNode(node.url);
    const now = after.nodes.find((one) => one.url === node.url)?.status;
    if (now?.in_sync) toast(t("{node} is in sync", { node: label }));
    else toast(now?.error ?? t("{node} did not end the round in sync", { node: label }), "bad");
  } catch (err) {
    toast(err.message, "bad");
  }
  await reload();
}

function nodeCard(node, overview, reload, openSync) {
  const status = node.status;
  const facts = [
    node.fetches
      ? pill("idle", t("Fetches from this node"))
      : node.name ? el("span.mono", node.url) : "",
    node.fetches && node.connected_from ? el("span", t("Connected from {address}", { address: node.connected_from })) : "",
    status?.node_id ? el("span", t("Node {node_id}", { node_id: status.node_id })) : "",
    status?.version ? el("span", `v${status.version}`) : "",
    status?.tls_expires_unix ? el("span", t("Certificate valid until {date}", { date: dateTime(status.tls_expires_unix) })) : "",
    status?.fetches_feeds ? el("span", t("Fetches its feeds itself")) : "",
    el("span", t("Last in sync {when}", { when: ago(status?.last_success_unix_secs) })),
  ].filter(Boolean);
  const problems = [
    status && !status.reachable && status.error ? status.error : null,
    ...(status?.refused ?? []),
  ].filter(Boolean);
  return panel(
    null,
    null,
    el(
      "div.cluster-node",
      el("div.cluster-node-head", el("h3", node.name ?? node.url), nodeState(status)),
      el("div.cluster-node-facts", facts),
      el("p", summary(node)),
      problems.length ? notice("warn", t("What the node refused or could not do"), null, el("ul", problems.map((line) => el("li.mono", line)))) : "",
      status?.warnings?.length ? el("ul.hint", status.warnings.map((line) => el("li", line))) : "",
      status?.scopes?.length ? scopeStates(status.scopes) : "",
      el(
        "div.row-actions",
        button(t("Choose what it gets"), () => openSync(node), { name: "bx-slider-alt" }),
        button(t("Sync now"), () => syncNodeDialog(node, overview, reload), { name: "bx-refresh" }),
        node.scopes ? button(t("Preview"), () => previewDialog(node.url), { name: "bx-show" }) : "",
        button(t("Check connection"), () => checkDialog(node), { name: "bx-pulse" }),
        button(t("New key for this node"), async () => {
          const sure = await confirmDialog({
            title: t("Give {node} a new key?", { node: node.name ?? node.url }),
            body: t("The node gets a new key of its own first; the old one stops working on it. The other nodes keep theirs."),
            action: t("New key"),
            danger: false,
          });
          if (!sure) return;
          const result = await api.rotateClusterNodeKey(node.url);
          if (result.switched) toast(t("{node} uses its new key", { node: node.name ?? node.url }));
          else toast(t("The key was not changed: {nodes}", { nodes: result.nodes.filter((one) => one.error).map((one) => one.error).join(", ") }), "bad");
          await reload();
        }, { kind: "quiet", name: "bx-key" }),
        button(t("New join command"), async () => {
          commandDialog(await issueCommand({ address: node.url, name: node.name ?? undefined }));
          await reload();
        }, { name: "bx-terminal" }),
        button(t("Remove"), () => removeNode(node, reload), { kind: "quiet", name: "bx-trash" }),
      ),
    ),
  );
}

function removeNode(node, reload) {
  const label = node.name ?? node.url;
  const draft = { disconnect: "keep" };
  formDialog({
    title: t("Remove {node}?", { node: label }),
    intro: t("It stops getting changes from this node, and its key stops working."),
    fields: [
      field(t("On the node itself"), select(draft.disconnect, [
        ["keep", t("Disconnect it; the domains it got from here become its own")],
        ["remove", t("Disconnect it and remove the domains it got from here")],
        ["none", t("Leave it as it is; I run sudo ditchddos cluster leave there myself")],
      ], (value) => { draft.disconnect = value; })),
    ],
    submit: t("Remove"),
    onSubmit: async () => {
      try {
        await api.removeClusterNode(node.url, draft.disconnect === "none" ? null : draft.disconnect);
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 502) throw err;
        const anyway = await confirmDialog({
          title: t("{node} could not be disconnected", { node: label }),
          body: t("{error}. Remove it here anyway? Then run sudo ditchddos cluster leave on it yourself.", { error: err.message }),
          action: t("Remove anyway"),
        });
        if (!anyway) return;
        await api.removeClusterNode(node.url, null);
      }
      toast(t("Removed {node}", { node: label }));
      await reload();
    },
  });
}

async function rotateCa(reload, force = false) {
  if (!force) {
    const sure = await confirmDialog({
      title: t("Move the cluster to a new CA?"),
      body: t("Every node first trusts both CAs and gets a certificate from the new one; then this panel switches, and the nodes drop the old CA. If a node refuses, everything goes back. No restart is needed."),
      action: t("Move to a new CA"),
      danger: false,
    });
    if (!sure) return;
  }
  const result = await api.rotateClusterCa(force);
  if (!result.switched && result.skipped.length && !force && result.nodes.length === 0) {
    const anyway = await confirmDialog({
      title: t("Some nodes cannot take a new CA"),
      body: t("{nodes} cannot take part: unreachable, on an older release, or with certificates of their own. Continue without them? They then need a new join command.", { nodes: result.skipped.map(nodeName).join(", ") }),
      action: t("Continue without them"),
    });
    if (anyway) await rotateCa(reload, true);
    return;
  }
  if (result.switched) {
    const later = result.nodes.filter((one) => one.result?.Err ?? one.result?.err);
    toast(later.length ? t("Moved to a new CA; some nodes still trust the old one too") : t("Every node uses the new CA"));
  } else {
    toast(t("The CA was not changed: {error}", { error: result.error ?? "" }), "bad");
  }
  await reload();
}

function advancedSection(overview, reload) {
  const draft = {
    api_bind: overview.api_bind,
    sync_interval_secs: overview.sync_interval_secs,
    tls: overview.tls ? { ...overview.tls } : { cert_path: null, key_path: null, ca_path: null },
  };
  const optional = (value) => (value.trim() === "" ? null : value.trim());
  const tlsPath = (key, label) =>
    field(label, input(draft.tls[key] ?? "", (value) => { draft.tls[key] = optional(value); }, { class: "input mono" }));
  const rotate = async () => {
    const sure = await confirmDialog({
      title: t("Rotate the cluster API key?"),
      body: t("Every node gets a new key of its own first. If any node refuses it, the others get their old key back and nothing changes."),
      action: t("Rotate key"),
      danger: false,
    });
    if (!sure) return;
    const result = await api.rotateApiKey();
    const failed = result.nodes.filter((node) => node.error);
    if (result.switched) toast(t("Every node now uses a new key of its own"));
    else toast(t("The key was not rotated: {nodes}", { nodes: failed.map((node) => `${nodeName(node.node)} (${node.error})`).join(", ") }), "bad");
    await reload();
  };
  return section(
    t("Advanced"),
    t("Set by joining; change them only when you know why. The address and TLS apply after a restart."),
    el(
      "div.field-grid",
      field(t("Cluster API address"), input(draft.api_bind, (value) => { draft.api_bind = value; }, { class: "input mono" }), t("Where a worker listens for its panel.")),
      field(t("Sync every"), durationInput(draft.sync_interval_secs, (value) => { draft.sync_interval_secs = value; }, { min: 1 })),
    ),
    el("h3.subhead", t("Mutual TLS")),
    overview.managed_tls ? el("p.hint", t("The panel keeps these certificates and the cluster CA in certs/cluster.")) : "",
    el("div.field-grid", tlsPath("cert_path", t("Certificate")), tlsPath("key_path", t("Private key")), tlsPath("ca_path", t("CA that signs the other side"))),
    button(t("Save cluster settings"), async () => {
      const tls = Object.values(draft.tls).some(Boolean) ? draft.tls : null;
      await api.updateNodeSection("cluster", {
        worker_nodes: overview.nodes.map((node) => node.url),
        api_bind: draft.api_bind,
        sync_interval_secs: draft.sync_interval_secs,
        tls,
        peer_scopes: Object.fromEntries(overview.nodes.filter((node) => node.scopes).map((node) => [node.url, node.scopes])),
        accept: overview.receiver.accept ?? null,
        local_paths: overview.receiver.local_paths ?? [],
      });
      toast(t("Cluster settings saved"));
      await reload();
    }, { kind: "primary", name: "bx-save" }),
    el("h3.subhead", t("API key")),
    el("p.hint", t("Each node has a key of its own, so one node's key opens no other. Keys never leave the nodes.")),
    button(t("New keys for every node"), rotate, { name: "bx-key" }),
    overview.managed_tls
      ? [
        el("h3.subhead", t("Cluster CA")),
        el("p.hint", t("Node certificates come from this CA and are renewed by themselves. Move to a new CA if its key may have leaked.")),
        button(t("Move to a new CA"), () => rotateCa(reload), { name: "bx-certification" }),
      ]
      : "",
  );
}

// Which node holds each shared address, and which networks each one announces.
function availabilitySection(nodes) {
  const holders = new Map();
  for (const { node, report } of nodes) {
    for (const { address, held } of report.addresses) {
      holders.set(address, [...(holders.get(address) ?? []), ...(held ? [node] : [])]);
    }
  }
  const warnings = [...holders].flatMap(([address, held]) => {
    if (held.length === 1) return [];
    return [held.length
      ? notice("bad", t("Several nodes hold {address}", { address }), t("They do not hear each other. Check that VRRP (IP protocol 112) passes between them."))
      : notice("bad", t("No node holds {address}", { address }), t("What points at it is down. Check keepalived on each node."))];
  });
  return section(
    t("High availability"),
    t("When a node fails or is drained, another one takes over its addresses."),
    ...warnings,
    table([
      { title: t("Node"), cell: ({ node }) => el("strong", node) },
      { title: t("State"), cell: ({ report }) => (report.draining ? pill("warn", t("Drained")) : pill("good", t("In service"))) },
      {
        title: t("Shared addresses"),
        cell: ({ report }) => report.addresses.map(({ address, held }) => el("div", el("span.mono", address), " ", held ? pill("good", t("held here")) : pill("idle", t("standby")))),
      },
      {
        title: t("Announced networks"),
        cell: ({ report }) => report.networks.map((network) => el("div", el("span.mono", network), " ", report.announced ? pill("good", t("announced")) : pill("warn", t("not announced")))),
      },
    ], nodes),
    el("p.hint", t("Take a node out of service with “ditchddos ha drain” on it, and back in with “ditchddos ha resume”.")),
  );
}

export async function render(root, params = []) {
  const tabs = paneTabs([
    ["nodes", t("Nodes"), t("The nodes this one sends to, whether they are in step, and how they connect.")],
    ["sync", t("Synchronization"), t("Which data and which domains each node gets.")],
    ["receive", t("This node receives"), t("What this node takes from another node, and what it keeps as its own.")],
    ["advanced", t("Advanced"), t("Cluster address, certificates and keys.")],
  ], params[0]);
  let overview = null;
  drafts.clear();
  const openSync = (node) => {
    chosenNode = node.url;
    drawSync();
    tabs.choose("sync");
    window.scrollTo(0, 0);
  };
  function drawSync() {
    if (overview) tabs.pane("sync").replaceChildren(...[syncSections(overview, reload, drawSync)].flat());
  }
  async function reload() {
    try {
      overview = await api.cluster();
    } catch (err) {
      tabs.pane("nodes").replaceChildren(notice("bad", t("The cluster could not be loaded"), err.message));
      return;
    }
    loadNodeNames();
    const nodes = overview.nodes;
    const settings = {
      worker_nodes: nodes.map((node) => node.url),
      api_bind: overview.api_bind,
      sync_interval_secs: overview.sync_interval_secs,
      tls: overview.tls,
      peer_scopes: Object.fromEntries(nodes.filter((node) => node.scopes).map((node) => [node.url, node.scopes])),
      accept: overview.receiver.accept,
      local_paths: overview.receiver.local_paths,
      fetches: Boolean(overview.fetches_from),
    };
    const receives = overview.mode === "All" || overview.mode === "WafOnly";
    tabs.pane("nodes").replaceChildren(
      ...(overview.ha.length ? [availabilitySection(overview.ha)] : []),
      section(
        t("Nodes this one sends to"),
        t("This node is {node_id}. Each node gets the settings you choose for it, and keeps the domains added there.", { node_id: overview.node_id }),
        nodes.length === 0
          ? empty(t("No nodes yet"), t("Add a node to get the command that joins it."), button(t("Add a node"), () => addNode(overview, reload), { kind: "primary", name: "bx-plus" }))
          : nodes.map((node) => nodeCard(node, overview, reload, openSync)),
      ),
    );
    drawSync();
    announceUnsaved(overview);
    tabs.pane("receive").replaceChildren(
      overview.fetches_from
        ? notice("info", t("Fetches from its source"), t("This node connects to {url} and takes its settings over that connection. It opens no port of its own.", { url: overview.fetches_from }))
        : "",
      receives
        ? receiverSection(settings, reload, overview.own_domains)
        : notice("info", t("This node takes nothing"), t("A node that runs only the panel sends settings and takes none.")),
    );
    tabs.pane("advanced").replaceChildren(advancedSection(overview, reload));
  }
  tabs.pane("nodes").append(skeleton(4));
  root.append(
    header(
      t("Clusters"),
      t("Keep spare and extra nodes in step with this one, or take settings from another node."),
      button(t("Sync now"), async () => {
        await api.clusterSyncNow();
        toast(t("Syncing every node"));
        setTimeout(reload, 2000);
      }, { name: "bx-refresh" }),
      button(t("Add a node"), async () => addNode(await api.cluster(), reload), { kind: "primary", name: "bx-plus" }),
    ),
    ...tabs.nodes,
  );
  await reload();
  return null;
}

// The domain's place in the cluster, for its settings page: which nodes get it and what of it, or,
// on a node that takes pushes, what its source manages. Empty without access to the cluster.
export function domainClusterSection(name) {
  const slot = el("div");
  const draw = async () => {
    let overview;
    try {
      overview = await api.cluster();
    } catch {
      return;
    }
    const managed = overview.managed_domains?.[name];
    const parts = [];
    if (managed) {
      parts.push(notice(
        "info",
        t("Managed by {source}", { source: overview.source }),
        managed.length
          ? t("{scopes} of this domain follow {source}: change them there. The rest is this node's.", { scopes: managed.map(scopeName).join(", "), source: overview.source })
          : t("The domain came from {source}, which sends nothing of it that this node takes.", { source: overview.source }),
      ));
    } else if (overview.source && overview.own_domains?.includes(name)) {
      parts.push(el("p.hint", t("This domain is this node's own: {source} never changes it.", { source: overview.source })));
    }
    if (overview.nodes.length) {
      const local = (overview.local_domains ?? []).includes(name);
      parts.push(toggle(local, async (value) => {
        await api.setLocalDomain(name, value);
        toast(value ? t("{domain} stays on this node only", { domain: name }) : t("The nodes get {domain} again", { domain: name }));
        await draw();
      }, t("Keep on this node only"), t("No node gets this domain, whatever it is set to get. Nodes that already took it remove it.")));
      if (!local) {
        const getting = overview.nodes.filter((node) => !node.scopes || !node.domains || node.domains.map(lower).includes(lower(name)));
        parts.push(el(
          "p",
          getting.length
            ? t("Nodes that get it: {nodes}", { nodes: getting.map((node) => node.name ?? node.url).join(", ") })
            : t("No node gets it."),
          " ",
          el("a", { href: "#/clusters/sync" }, t("Every domain on every node")),
        ));
        parts.push(...overview.nodes.map((node) => domainNodeRow(node, name, overview, draw)));
      }
    }
    if (parts.length === 0) {
      slot.replaceChildren();
      return;
    }
    slot.replaceChildren(section(
      t("Cluster"),
      overview.nodes.length ? t("Which nodes get this domain and what of it. Saved at once, for that node only.") : t("Where this domain's settings come from."),
      ...parts,
    ));
  };
  draw();
  return slot;
}

function domainNodeRow(node, name, overview, redraw) {
  const { domains } = overview;
  const label = node.name ?? node.url;
  const head = el("div.cluster-node-head", el("strong", label), presence(node, overview, name));
  if (!node.scopes) {
    return el("div.cluster-domain-node", head, el("p.hint", t("Gets the whole configuration, every domain with it.")));
  }
  const gets = !node.domains || node.domains.includes(name);
  const own = node.domain_scopes?.[name];
  const chosen = [...(own ?? DOMAIN_SCOPES.filter((scope) => node.scopes.includes(scope)))];
  const draft = { gets, mode: own ? "own" : "node" };
  const pickers = el("div");
  const save = async () => {
    let list = node.domains;
    if (!draft.gets) list = (node.domains ?? domains).filter((other) => other !== name);
    else if (list && !list.includes(name)) list = [...list, name];
    const domainScopes = { ...(node.domain_scopes ?? {}) };
    if (draft.gets && draft.mode === "own") domainScopes[name] = chosen;
    else delete domainScopes[name];
    await api.updateClusterNode({ url: node.url, name: node.name ?? null, scopes: node.scopes, domains: list, domain_scopes: domainScopes });
    toast(t("Saved what {node} gets", { node: label }));
    await redraw();
  };
  const drawPickers = () => pickers.replaceChildren(
    draft.gets
      ? select(draft.mode, [["node", t("What the node gets for every domain")], ["own", t("Only chosen settings")]], (value) => { draft.mode = value; drawPickers(); })
      : "",
    draft.gets && draft.mode === "own" ? el("div.scope-picker", checkboxes(DOMAIN_SCOPES, chosen, scopeName)) : "",
  );
  drawPickers();
  return el(
    "div.cluster-domain-node",
    head,
    el("label.checkbox", el("input", { type: "checkbox", checked: gets, onchange: (event) => { draft.gets = event.target.checked; drawPickers(); } }), t("Gets this domain")),
    pickers,
    el("div.row-actions", button(t("Save for {node}", { node: label }), save, { name: "bx-save" })),
  );
}
