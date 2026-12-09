import { ApiError, api } from "../api.js";
import { el } from "../dom.js";
import { ago } from "../format.js";
import {
  button, confirmDialog, copyButton, empty, field, formDialog, header, infoDialog, input, notice,
  numberInput, panel, pill, section, segmented, skeleton, toast,
} from "../ui.js";
import { t } from "../i18n.js";
import { SCOPES, previewDialog, receiverSection, scopeName, scopePicker, scopeStates } from "./edgesync.js";

const DOMAIN_SCOPES = ["domains", "domain_backends", "waf", "under_attack", "certificates"];

function nodeState(status) {
  if (!status) return pill("idle", t("Not synced yet"));
  if (!status.reachable) return pill("bad", t("Unreachable"));
  if (status.refused?.length) return pill("warn", t("Partly synced"));
  return status.in_sync ? pill("good", t("In sync")) : pill("warn", t("Out of sync"));
}

function summary(node) {
  if (!node.scopes) return t("The whole configuration");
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
      segmented(draft.whole ? "whole" : "chosen", [
        ["chosen", t("Chosen settings")],
        ["whole", t("The whole configuration")],
      ], (value) => { draft.whole = value === "whole"; draw(); }, t("What it gets")),
      draft.whole
        ? el("p.hint", t("As a worker from before this page: it takes everything shared and keeps no domains of its own. Choose settings to let it keep them."))
        : [
            scopePicker(draft.scopes, t("Kinds of settings")),
            segmented(draft.everyDomain ? "every" : "chosen", [
              ["every", t("Every domain")],
              ["chosen", t("Chosen domains")],
            ], (value) => { draft.everyDomain = value === "every"; draw(); }, t("Domains")),
            draft.everyDomain
              ? ""
              : el("fieldset.scope-picker", el("legend", t("Domains it gets")), checkboxes(domains, draft.domains, (name) => el("span.mono", name))),
            el("p.hint", t("A domain it took from here and no longer gets is removed there. Its own domains stay.")),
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
          await api.updateClusterNode({
            url: node.url,
            name: node.name ?? null,
            scopes: draft.whole ? null : draft.scopes,
            domains: draft.whole ? null : chosen,
            domain_scopes: draft.whole ? {} : own,
          });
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
        button(t("New join command"), async () => {
          commandDialog(await issueCommand({ address: node.url, name: node.name ?? undefined }));
          await reload();
        }, { name: "bx-terminal" }),
        button(t("Remove"), async () => {
          const sure = await confirmDialog({
            title: t("Remove {node}?", { node: node.name ?? node.url }),
            body: t("It keeps what it has and stops getting changes from this node."),
            action: t("Remove"),
          });
          if (!sure) return;
          await api.removeClusterNode(node.url);
          toast(t("Removed {node}", { node: node.name ?? node.url }));
          await reload();
        }, { kind: "quiet", name: "bx-trash" }),
      ),
      slot,
    ),
  );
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
      body: t("A new key goes to every worker first. If any worker refuses it, the others get the old key back and nothing changes."),
      action: t("Rotate key"),
      danger: false,
    });
    if (!sure) return;
    const result = await api.rotateApiKey();
    const failed = result.nodes.filter((node) => node.error);
    if (result.switched) toast(t("Every node now uses the new API key"));
    else toast(t("The key was not rotated: {nodes}", { nodes: failed.map((node) => `${node.node} (${node.error})`).join(", ") }), "bad");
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
    el("p.hint", overview.api_key_set ? t("A key is set. It never leaves the nodes.") : t("No key is set, so workers cannot be managed.")),
    button(overview.api_key_set ? t("Rotate the API key") : t("Generate an API key"), rotate, { name: "bx-key" }),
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
