import { ApiError, api } from "../api.js";
import { el } from "../dom.js";
import { ago, dateTime } from "../format.js";
import {
  button, confirmDialog, copyButton, empty, field, formDialog, header, infoDialog, input, notice,
  numberInput, panel, pill, section, segmented, select, skeleton, toast,
} from "../ui.js";
import { t } from "../i18n.js";
import { SCOPES, previewDialog, receiverSection, scopeName, scopePicker, scopeStates } from "./edgesync.js";
import { loadNodeNames, nodeName } from "../nodes.js";

export const DOMAIN_SCOPES = ["domains", "domain_backends", "waf", "under_attack", "certificates"];

const STEPS = {
  settings: () => t("Settings"),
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
    el("p.hint", t("This node reaches it at {url}. Let this node through to port {port} there.", { url: result.url, port: result.port })),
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

function addNode(reload) {
  const draft = { address: "", port: 9443, name: "" };
  formDialog({
    title: t("Add a node"),
    intro: t("The panel issues a command for it. Paste it on the other server and restart the service there; it then takes the settings you choose from this node, and keeps its own domains."),
    fields: [
      field(t("Address of the node"), input("", (value) => { draft.address = value; }, { class: "input mono", placeholder: "10.0.0.2", required: true }),
        t("How this node reaches it: an IP address or a host name.")),
      field(t("Cluster API port"), numberInput(draft.port, (value) => { draft.port = value; }, { min: 1, max: 65535 })),
      field(t("Name"), input("", (value) => { draft.name = value; }, { class: "input", maxlength: 64, placeholder: "backup-de" }),
        t("Shown here instead of the address.")),
    ],
    submit: t("Issue the command"),
    onSubmit: async () => {
      const result = await issueCommand({ address: draft.address, port: draft.port || undefined, name: draft.name || undefined });
      await reload();
      commandDialog(result);
    },
  });
}

function checkboxes(values, chosen, nameOf) {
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
        },
      }),
      nameOf(value),
    ),
  );
}

function nodeEditor(node, domains, reload) {
  const draft = {
    whole: !node.scopes,
    scopes: [...(node.scopes ?? SCOPES.map(([scope]) => scope))],
    everyDomain: !node.domains,
    domains: [...(node.domains ?? domains)],
    own: structuredClone(node.domain_scopes ?? {}),
  };
  const body = el("div.cluster-editor");

  const domainRows = () => {
    const listed = draft.everyDomain ? domains : draft.domains;
    if (listed.length === 0) return empty(t("No domains"));
    return el(
      "div.cluster-domains",
      listed.map((domain) => {
        const own = draft.own[domain];
        return el(
          "div.cluster-domain",
          el(
            "label.checkbox",
            el("input", {
              type: "checkbox",
              checked: Boolean(own),
              onchange: (event) => {
                if (event.target.checked) draft.own[domain] = DOMAIN_SCOPES.filter((scope) => draft.scopes.includes(scope));
                else delete draft.own[domain];
                draw();
              },
            }),
            el("strong.mono", domain),
          ),
          own ? el("div.scope-picker", checkboxes(DOMAIN_SCOPES, own, scopeName)) : "",
        );
      }),
    );
  };

  function draw() {
    body.replaceChildren(
      // Only a node that still gets the whole configuration sees that choice, to leave it.
      node.scopes ? "" : segmented(draft.whole ? "whole" : "chosen", [
        ["chosen", t("Chosen settings")],
        ["whole", t("The whole configuration (outdated)")],
      ], (value) => { draft.whole = value === "whole"; draw(); }, t("What it gets")),
      draft.whole
        ? ""
        : segmented(presetOf(draft.scopes), [
          ...PRESETS.map(([key, label]) => [key, label()]),
          ["custom", t("Chosen by hand")],
        ], (value) => {
          const preset = PRESETS.find(([key]) => key === value);
          if (preset) draft.scopes.splice(0, draft.scopes.length, ...preset[2]());
          draw();
        }, t("Profile")),
      draft.whole
        ? notice("warn", t("Outdated way of syncing"), t("The node takes everything shared and keeps no domains of its own, and a later release drops this. Choose settings instead: with every kind ticked it gets the same."))
        : [
            scopePicker(draft.scopes, t("Kinds of settings"), draw),
            segmented(draft.everyDomain ? "every" : "chosen", [
              ["every", t("Every domain")],
              ["chosen", t("Chosen domains")],
            ], (value) => { draft.everyDomain = value === "every"; draw(); }, t("Domains")),
            draft.everyDomain
              ? ""
              : el("fieldset.scope-picker", el("legend", t("Domains it gets")), checkboxes(domains, draft.domains, (name) => el("span.mono", name))),
            el("p.hint", t("A domain it took from here and no longer gets is removed there. Its own domains stay.")),
            el("p.hint", t("A domain the node already has takes its settings from here; a domain only the node has is left as it is.")),
            el(
              "details.cluster-advanced",
              { open: Object.keys(draft.own).length > 0 },
              el("summary", t("Settings of single domains")),
              el("p.hint", t("Tick a domain to choose what it gets in place of the kinds above, such as only WAF and certificates.")),
              domainRows(),
            ),
          ],
      el(
        "div.row-actions",
        button(t("Save"), async () => {
          const chosen = draft.everyDomain ? null : draft.domains.filter((name) => domains.includes(name) || node.domains?.includes(name));
          const own = Object.fromEntries(Object.entries(draft.own).filter(([name]) => draft.everyDomain || draft.domains.includes(name)));
          const next = {
            url: node.url,
            name: node.name ?? null,
            scopes: draft.whole ? null : draft.scopes,
            domains: draft.whole ? null : chosen,
            domain_scopes: draft.whole ? {} : own,
          };
          const { lines, removes } = impact(node, next, domains);
          const sure = await confirmDialog({
            title: t("Save what {node} gets?", { node: node.name ?? node.url }),
            body: lines.length ? el("ul", lines.map((line) => el("li", line))) : t("Nothing changes for this node."),
            action: t("Save"),
            danger: removes,
          });
          if (!sure) return;
          await api.updateClusterNode(next);
          toast(t("Saved what {node} gets", { node: node.name ?? node.url }));
          await reload();
        }, { kind: "primary", name: "bx-save" }),
      ),
    );
  }
  draw();
  return body;
}

function nodeCard(node, domains, reload) {
  const status = node.status;
  let editing = null;
  const slot = el("div");
  const toggleEditor = () => {
    editing = editing ? null : nodeEditor(node, domains, reload);
    slot.replaceChildren(editing ?? "");
  };
  const facts = [
    node.name ? el("span.mono", node.url) : "",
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
        button(t("Choose what it gets"), toggleEditor, { name: "bx-slider-alt" }),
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
      slot,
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
      field(t("Sync every (seconds)"), numberInput(draft.sync_interval_secs, (value) => { draft.sync_interval_secs = value; }, { min: 1 })),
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

export async function render(root) {
  const body = el("div", skeleton(4));
  async function reload() {
    let overview;
    try {
      overview = await api.cluster();
    } catch (err) {
      body.replaceChildren(notice("bad", t("The cluster could not be loaded"), err.message));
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
    };
    const receives = overview.mode === "All" || overview.mode === "WafOnly";
    body.replaceChildren(
      section(
        t("Nodes this one sends to"),
        t("This node is {node_id}. Each node gets the settings you choose for it, and keeps the domains added there.", { node_id: overview.node_id }),
        nodes.length === 0
          ? empty(t("No nodes yet"), t("Add a node to get the command that joins it."), button(t("Add a node"), () => addNode(reload), { kind: "primary", name: "bx-plus" }))
          : nodes.map((node) => nodeCard(node, overview.domains, reload)),
      ),
      receives ? receiverSection(settings, reload, overview.own_domains) : "",
      advancedSection(overview, reload),
    );
  }
  root.append(
    header(
      t("Clusters"),
      t("Keep spare and extra nodes in step with this one, or take settings from another node."),
      button(t("Sync now"), async () => {
        await api.clusterSyncNow();
        toast(t("Syncing every node"));
        setTimeout(reload, 2000);
      }, { name: "bx-refresh" }),
      button(t("Add a node"), () => addNode(reload), { kind: "primary", name: "bx-plus" }),
    ),
    body,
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
      parts.push(...overview.nodes.map((node) => domainNodeRow(node, name, overview.domains, draw)));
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

function domainNodeRow(node, name, domains, redraw) {
  const label = node.name ?? node.url;
  if (!node.scopes) {
    return el("div.cluster-domain-node", el("strong", label), el("p.hint", t("Gets the whole configuration, every domain with it.")));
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
    el("strong", label),
    el("label.checkbox", el("input", { type: "checkbox", checked: gets, onchange: (event) => { draft.gets = event.target.checked; drawPickers(); } }), t("Gets this domain")),
    pickers,
    el("div.row-actions", button(t("Save for {node}", { node: label }), save, { name: "bx-save" })),
  );
}
