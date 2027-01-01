import { api } from "../api.js";
import { addBanDialog, creatorName, editBanDialog, expiryName, scopeName } from "../bans.js";
import { ACTION_COLORS, drawLines } from "../charts.js";
import { el } from "../dom.js";
import { ago, compact, count, duration, inRange } from "../format.js";
import { dropName } from "../presets.js";
import {
  button,
  confirmDialog,
  copyButton,
  durationInput,
  empty,
  failure,
  field,
  fold,
  paneTabs,
  header,
  input,
  linesInput,
  notice,
  numberInput,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { limitsSection } from "./xdplimits.js";
import { captureSection, hostFirewallSection, servicesSection } from "./xdpfirewall.js";
import { shieldSections } from "./xdpshield.js";
import { later } from "../poll.js";
import { t, tn } from "../i18n.js";
import { nodeName } from "../nodes.js";

const PAGE_SIZE = 25;
const REFRESH_MS = 15_000;
const RANGES = [
  ["1", t("1 hour")],
  ["24", t("24 hours")],
  ["168", t("7 days")],
];

const PRESETS = [
  ["preset_ditchddos", t("Bans from the WAF"), t("Addresses from Block and ban rules.")],
  ["preset_ratelimit", t("Bans from rate limits"), t("Addresses over a hard limit.")],
  ["preset_geoblock", t("Geoblocking"), t("Country sets marked for L3 under IP sets.")],
  ["preset_malicious", t("Malicious networks"), t("Lists marked for L3 under IP sets.")],
  ["preset_asn", t("Networks by AS"), t("ASN sets marked to block at L3 under IP sets.")],
  ["preset_anti_amp", t("Anti-amplification"), t("UDP floods from DNS, NTP, SSDP and memcached reflectors.")],
  ["preset_tls_anomaly", t("TLS anomalies"), t("Malformed handshakes on port 443.")],
  ["preset_quic_anomaly", t("QUIC anomalies"), t("Undersized Initial packets on UDP port 443.")],
  ["preset_synflood", t("SYN floods"), t("Per-source SYN limit, and SYN-ACKs nobody asked for.")],
  ["preset_icmp", t("ICMP floods"), t("Metered pings and bogus messages. Path MTU discovery always passes.")],
  ["preset_fragment", t("Fragment attacks"), t("Tiny and overlapping fragments, and a per-source limit.")],
  ["preset_l4_anomaly", t("Protocol anomalies"), t("Impossible TCP flags and malformed headers.")],
  ["preset_byte_rate", t("Bandwidth limit"), t("Bytes per second from one source.")],
];

const REASONS = {
  ditchddos: t("WAF ban"),
  ratelimit: t("Rate limit"),
  manual: t("Manual"),
};

const SET_KINDS = {
  manual: t("Blocked by hand"),
  uptime: t("Uptime monitors"),
  malicious: t("Malicious networks"),
  geoip: t("Country"),
  asn: t("Networks by AS"),
  asn_pass: t("Let through by AS"),
  geoip_pass: t("Country let through"),
  malicious_pass: t("Network let through"),
  trusted: t("Trusted networks"),
};

function presetsSection(settings) {
  return section(
    t("Presets"),
    t("Turning one off stops its blocking on every node."),
    el(
      "div.toggle-list",
      PRESETS.map(([key, label, hint]) =>
        toggle(settings[key], async (value) => {
          settings[key] = value;
          try {
            await api.updatePresets(settings);
            toast(value ? t("{label} on", { label }) : t("{label} off", { label }));
          } catch (err) {
            failure(err);
          }
        }, label, hint),
      ),
    ),
  );
}

const ATTACH = "sudo systemctl enable --now ditchddos-xdp@eth0";

function attachHelp() {
  return el(
    "div.command-help",
    el("p", t("To turn the filter on, run this on the server, with the name of its network card in place of eth0:")),
    el("div.command", el("code", ATTACH), copyButton(ATTACH, "")),
    el("p.hint", t("ip -br link lists the network cards. Turning it on does not interrupt open connections.")),
  );
}

function internalInterfaces(settings) {
  let draft = [...(settings.internal_interfaces ?? [])];
  return el(
    "div",
    field(
      t("Interfaces without outside traffic"),
      linesInput(draft, (values) => { draft = values; }, { class: "input mono", rows: 4 }),
      t("Container bridges and the like, one per line; a trailing * matches the rest of the name. Traffic arriving on these was already filtered on the interface that brought it in, so they are not listed as interfaces without XDP. Applies to this node only."),
    ),
    button(t("Save internal interfaces"), async () => {
      try {
        const saved = await api.updatePresets({ ...settings, internal_interfaces: draft });
        settings.internal_interfaces = saved.xdp.internal_interfaces;
        toast(t("Internal interfaces saved"));
      } catch (err) {
        failure(err);
      }
    }, { kind: "primary" }),
  );
}

function dropsTable(series) {
  const nodes = series.by_node.map((node) => node.node);
  const rows = series.by_preset.map((preset) => ({
    preset: preset.preset,
    packets: preset.packets,
    nodes: Object.fromEntries(
      series.by_node.map((node) => [
        node.node,
        node.by_preset.find((entry) => entry.preset === preset.preset)?.packets ?? 0,
      ]),
    ),
  }));
  return table(
    [
      { title: t("Preset"), cell: (row) => dropName(row.preset) },
      { title: t("All nodes"), cell: (row) => compact(row.packets) },
      ...(nodes.length > 1
        ? nodes.map((node) => ({ title: nodeName(node), cell: (row) => compact(row.nodes[node]) }))
        : []),
    ],
    rows,
    { rowKey: (row) => row.preset },
  );
}

function setProblems(set) {
  const parts = [];
  if (set.too_broad) parts.push(t("{too_broad} too broad", { too_broad: count(set.too_broad) }));
  if (set.shadowed) parts.push(t("{shadowed} named by an earlier set", { shadowed: count(set.shadowed) }));
  if (set.kept_foreign) parts.push(t("{kept_foreign} left to an entry added with ditchddos-xdp", { kept_foreign: count(set.kept_foreign) }));
  if (set.not_loaded) parts.push(t("{not_loaded} did not fit in the map", { not_loaded: count(set.not_loaded) }));
  return parts.join(", ");
}

function setState(set) {
  if (set.missing) return statusDot("bad", t("No set with this name"));
  if (!set.preset_enabled) return statusDot("idle", t("Preset off"));
  if (set.error) return statusDot("bad", t("Unreadable, kept as loaded"));
  if (set.not_loaded) return statusDot("bad", t("Map full"));
  if (set.too_broad || set.kept_foreign) return statusDot("warn", t("Partly loaded"));
  return statusDot("good", t("Loaded"));
}

function setsTable(xdp) {
  const rows = xdp.nodes.flatMap((node) =>
    (node.status?.sync?.sets ?? [])
      .filter((set) => (set.kind !== "manual" && set.kind !== "trusted") || set.prefixes > 0)
      .map((set) => ({ ...set, node: node.node, at: node.status.sync.at })),
  );
  if (rows.length === 0) {
    return empty(t("No set goes to XDP"), t("Mark country or malicious sets for L3 under IP sets."));
  }
  return table(
    [
      { title: t("Set"), cell: (row) => el("div", el("strong", row.name), el("div.hint", SET_KINDS[row.kind])) },
      { title: t("Node"), cell: (row) => el("div", nodeName(row.node), el("div.hint", t("synced {ago}", { ago: ago(row.at) }))) },
      { title: t("State"), cell: (row) => setState(row) },
      { title: t("Prefixes"), cell: (row) => count(row.prefixes) },
      { title: t("At L3"), cell: (row) => count(row.loaded) },
      { title: t("Left out"), cell: (row) => row.error ?? setProblems(row) },
    ],
    rows,
    { rowKey: (row) => `${row.node} ${row.kind} ${row.name}` },
  );
}

function synProxySection() {
  const body = el("div");
  const nodesBox = el("div");
  let current = null;

  function drawNodes(xdp) {
    const rows = (xdp?.nodes ?? []).filter((n) => n.status?.synproxy || n.status?.missing_maps?.length);
    if (rows.length === 0) {
      nodesBox.replaceChildren(empty(t("No SYN proxy telemetry yet"), t("Attach ditchddos-xdp to an interface to see SYN proxy status.")));
      return;
    }
    nodesBox.replaceChildren(
      table(
        [
          { title: t("Node"), cell: (n) => el("strong", nodeName(n.node)) },
          {
            title: t("Active state"),
            cell: (n) => {
              const sp = n.status?.synproxy;
              if (!sp) return statusDot("warn", t("Missing maps: {maps}", { maps: (n.status?.missing_maps ?? []).join(", ") }));
              return sp.active
                ? statusDot("good", t("Active ({mode})", { mode: sp.mode }))
                : statusDot("idle", t("Standby ({mode})", { mode: sp.mode }));
            },
          },
          {
            title: t("Kernel support"),
            cell: (n) => {
              const sp = n.status?.synproxy;
              if (!sp) return t("Unknown");
              return sp.kernel_support
                ? statusDot("good", t("Full SYN proxy (6.9+ & TC attached)"))
                : statusDot("warn", t("Budget-only fallback"));
            },
          },
          { title: t("Validated sources"), cell: (n) => count(n.status?.synproxy?.validated_sources ?? 0) },
          { title: t("SYN-ACKs sent"), cell: (n) => compact(n.status?.synproxy?.synacks_sent ?? 0) },
          { title: t("Budget drops"), cell: (n) => compact(n.status?.synproxy?.budget_drops ?? 0) },
          { title: t("Protected ports"), mono: true, cell: (n) => (n.status?.synproxy?.ports ?? []).join(", ") || t("None") },
        ],
        rows,
        { rowKey: (n) => n.node },
      ),
    );
  }

  function drawForm(xdp) {
    const draft = structuredClone(xdp?.synproxy ?? {
      mode: "auto",
      auto_above_pps: 5000,
      auto_after_secs: 3,
      auto_off_after_secs: 60,
      synack_max_pps: 100000,
      synack_burst: 200000,
      validated_ttl_secs: 3600,
      validated_syn_pps: 100,
      validated_syn_burst: 200,
    });
    const set = (key) => (val) => { draft[key] = val; };
    body.replaceChildren(
      el(
        "div.field-grid",
        field(t("Mode"), select(draft.mode ?? "auto", [
          ["off", t("Off")],
          ["auto", t("Automatic (activates on SYN flood or Under Attack)")],
          ["on", t("Always on")],
        ], set("mode"))),
        field(t("Auto activate above (SYNs/s)"), numberInput(draft.auto_above_pps, set("auto_above_pps"))),
        field(t("Sustained for"), durationInput(draft.auto_after_secs, set("auto_after_secs"), { min: 1 })),
        field(t("Turn off after calm"), durationInput(draft.auto_off_after_secs, set("auto_off_after_secs"), { min: 1 })),
        field(t("SYN-ACK budget (per second)"), numberInput(draft.synack_max_pps, set("synack_max_pps"))),
        field(t("SYN-ACK burst"), numberInput(draft.synack_burst, set("synack_burst"))),
        field(t("Validated source TTL"), durationInput(draft.validated_ttl_secs, set("validated_ttl_secs"), { min: 60 })),
        field(t("Validated SYNs per address (per second)"), numberInput(draft.validated_syn_pps, set("validated_syn_pps"), { min: 1 })),
        field(t("Validated SYN burst"), numberInput(draft.validated_syn_burst, set("validated_syn_burst"), { min: 1 })),
      ),
      button(t("Save SYN proxy settings"), async () => {
        const saved = await api.updateSynProxy(draft);
        toast(t("Saved SYN proxy settings"));
        update(saved, true);
      }, { kind: "primary", name: "bx-save" }),
      el("h3.subhead", t("Nodes")),
      nodesBox,
    );
  }

  function update(xdp, forceRedraw = false) {
    const first = current === null;
    current = xdp;
    if (first || forceRedraw) drawForm(xdp);
    drawNodes(xdp);
  }

  return {
    node: section(
      t("SYN proxy"),
      t("Answers SYNs with syncookies in XDP, completes handshakes at TC ingress via bpf_sk_assign_tcp_reqsk, lets validated sources bypass cookies, and caps outbound SYN-ACKs."),
      body,
    ),
    update,
  };
}

function quicSection() {
  const body = el("div");
  const nodesBox = el("div");
  let current = null;

  function drawNodes(xdp) {
    const rows = (xdp?.nodes ?? []).filter((n) => n.status?.quic);
    if (rows.length === 0) {
      nodesBox.replaceChildren(empty(t("No QUIC XDP telemetry yet")));
      return;
    }
    nodesBox.replaceChildren(
      table(
        [
          { title: t("Node"), cell: (n) => el("strong", nodeName(n.node)) },
          {
            title: t("State"),
            cell: (n) => {
              const q = n.status.quic;
              if (!q.enabled) return statusDot("idle", t("Disabled"));
              return q.keyed ? statusDot("good", t("Validating CIDs")) : statusDot("warn", t("Waiting for CID key"));
            },
          },
          { title: t("Ports"), mono: true, cell: (n) => (n.status.quic.ports ?? []).join(", ") || t("None") },
          { title: t("Initial rate"), cell: (n) => t("{rate}/s (burst {burst})", { rate: count(n.status.quic.initial_pps), burst: count(n.status.quic.initial_burst) }) },
          { title: t("Unknown-version rate"), cell: (n) => t("{rate}/s (burst {burst})", { rate: count(n.status.quic.unknown_version_pps), burst: count(n.status.quic.unknown_version_burst) }) },
          {
            title: t("Key age"),
            cell: (n) => (n.status.quic.key_age_secs !== null && n.status.quic.key_age_secs !== undefined
              ? duration(n.status.quic.key_age_secs)
              : t("Not keyed")),
          },
        ],
        rows,
        { rowKey: (n) => n.node },
      ),
    );
  }

  function drawForm(xdp) {
    const draft = structuredClone(xdp?.quic ?? {
      enabled: true,
      initial_pps: 100,
      initial_burst: 200,
      unknown_version_pps: 10,
      unknown_version_burst: 20,
      cid_pps: 100000,
      cid_burst: 200000,
    });
    const set = (key) => (val) => { draft[key] = val; };
    body.replaceChildren(
      toggle(Boolean(draft.enabled), set("enabled"), t("Validate QUIC packets in XDP")),
      el(
        "div.field-grid",
        field(t("Initial rate per source (packets/s)"), numberInput(draft.initial_pps, set("initial_pps"))),
        field(t("Initial burst"), numberInput(draft.initial_burst, set("initial_burst"))),
        field(t("Unknown-version rate (packets/s)"), numberInput(draft.unknown_version_pps, set("unknown_version_pps"))),
        field(t("Unknown-version burst"), numberInput(draft.unknown_version_burst, set("unknown_version_burst"))),
        field(t("Packets per connection ID (per second)"), numberInput(draft.cid_pps, set("cid_pps"), { min: 1 })),
        field(t("Connection ID burst"), numberInput(draft.cid_burst, set("cid_burst"), { min: 1 })),
      ),
      button(t("Save QUIC validation settings"), async () => {
        const saved = await api.updateQuicXdp(draft);
        toast(t("Saved QUIC validation settings"));
        update(saved, true);
      }, { kind: "primary", name: "bx-save" }),
      el("h3.subhead", t("Nodes")),
      nodesBox,
    );
  }

  function update(xdp, forceRedraw = false) {
    const first = current === null;
    current = xdp;
    if (first || forceRedraw) drawForm(xdp);
    drawNodes(xdp);
  }

  return {
    node: section(
      t("QUIC validation"),
      t("Checks short-header and Handshake connection IDs against the rotating SipHash-2-4 key in XDP, drops UDP garbage on QUIC ports, and meters Initial packets per source."),
      body,
    ),
    update,
  };
}

function trustedSection() {
  const body = el("div");
  let current = null;

  function draw(xdp) {
    let draft = [...(xdp?.trusted_networks ?? [])];
    const effective = xdp?.trusted_effective ?? [];
    body.replaceChildren(
      field(t("Trusted networks"), linesInput(draft, (values) => { draft = values; }, { class: "input mono", rows: 4, placeholder: "203.0.113.7\n2001:db8::/48" }),
        t("Addresses or CIDRs, one per line, on every node. No list, country, feed or ban drops them in XDP, while rate limits and the SYN proxy still apply. Add your own address before turning on geoblocks or feeds.")),
      el("p.hint", effective.length === 0
        ? t("Nothing is trusted on this node yet.")
        : t("Trusted on this node, with the panel's allowed networks, trusted proxies and cluster nodes: {list}", { list: effective.join(", ") })),
      button(t("Save trusted networks"), async () => {
        const saved = await api.updateTrustedNetworks(draft);
        toast(t("Saved trusted networks"));
        update(saved, true);
      }, { kind: "primary", name: "bx-save" }),
    );
  }

  function update(xdp, forceRedraw = false) {
    const first = current === null;
    current = xdp;
    if (first || forceRedraw) draw(xdp);
  }

  return {
    node: section(
      t("Trusted networks"),
      t("Keeps administrators reachable over SSH and the panel whatever the lists and bans hold."),
      body,
    ),
    update,
  };
}

function genericInterfaces(node) {
  const modes = node.status?.attach_modes ?? [];
  return (node.status?.interfaces ?? []).filter((_, index) => modes[index] === "generic");
}

function interfaceList(status) {
  const names = status?.interfaces ?? [];
  if (names.length === 0) return el("span.hint", t("None attached"));
  const modes = status.attach_modes ?? [];
  const attached = names
    .map((name, index) => (modes[index] === "generic"
      ? t("{interface} (generic mode)", { interface: name })
      : modes[index] ? `${name} (${modes[index]})` : name))
    .join(", ");
  const uncovered = status.uncovered ?? [];
  if (uncovered.length === 0) return attached;
  return el("span", attached, el("br"), el("span.hint", t("Not running on {interfaces}", { interfaces: uncovered.join(", ") })));
}

function interfacesTable(xdp) {
  const rows = xdp?.nodes ?? [];
  if (rows.length === 0) return empty(t("No node reports XDP"));
  const generic = rows.flatMap((node) => genericInterfaces(node).map((name) => `${nodeName(node.node)}: ${name}`));
  const tableOf = (columns) => {
    const nodes = table(columns, rows, { rowKey: (node) => node.node });
    if (generic.length === 0) return nodes;
    return el(
      "div",
      notice(
        "warn",
        t("XDP runs in generic mode on {where}", { where: generic.join(", ") }),
        t("The driver of that interface has no native XDP support, so every packet costs several times more and is dropped only after the kernel has allocated a buffer for it. Holding a flood takes a network card whose driver supports native XDP."),
      ),
      nodes,
    );
  };
  return tableOf(
    [
      { title: t("Node"), cell: (node) => el("strong", nodeName(node.node)) },
      {
        title: t("Program"),
        cell: (node) => node.error
          ? statusDot("bad", node.error)
          : node.status?.loaded
            ? statusDot("good", t("Loaded"))
            : statusDot("idle", t("Not loaded")),
      },
      {
        title: t("Interfaces"),
        mono: true,
        cell: (node) => interfaceList(node.status),
      },
      {
        title: t("Dropped since maps were created"),
        cell: (node) => (node.status?.loaded ? compact(node.status.dropped.reduce((sum, entry) => sum + entry.packets, 0)) : ""),
      },
    ],
  );
}

export async function render(root, params = []) {
  let filter = "";
  let page = 0;
  let nodes = [];
  let manual = { bans: [], nodes: [] };
  let hours = 1;
  let timer = null;
  let stale = false;

  const state = el("div");
  const totals = el("div");
  const bans = el("div");
  const manualList = el("div");
  const dropsChart = el("div.chart");
  const dropsNote = el("p.hint");
  const dropsBreakdown = el("div");
  const sets = el("div");
  const interfaces = el("div");
  const limits = limitsSection();
  const synProxy = synProxySection();
  const quic = quicSection();
  const trusted = trustedSection();
  const hostFirewall = hostFirewallSection();
  const services = servicesSection();
  const captures = captureSection();
  const shield = shieldSections();

  const manualByTarget = () => new Map(manual.bans.map((ban) => [ban.target, ban]));

  const flush = (preset) => async () => {
    const sure = await confirmDialog({
      title: t("Remove all bans of {reason}?", { reason: REASONS[preset] }),
      body: t("Every address banned this way is let back in on every node."),
      action: t("Remove bans"),
    });
    if (!sure) return;
    const { removed } = await api.flushPreset(preset);
    toast(tn(removed, "Removed {n} ban", "Removed {n} bans"));
    await load();
  };

  const flushManual = async () => {
    const sure = await confirmDialog({
      title: t("Remove every manual ban?"),
      body: t("This empties the list, lifts its subnets, and lifts addresses banned with ditchddos-xdp ban, on every node."),
      action: t("Remove manual bans"),
    });
    if (!sure) return;
    const { removed, listed } = await api.flushPreset("manual");
    toast(t("Removed {listed} and {removed}", { listed: tn(listed, "{n} listed ban", "{n} listed bans"), removed: tn(removed, "{n} address", "{n} addresses") }));
    await load();
  };

  const removeListed = async (ban) => {
    await api.removeBan(ban.target);
    toast(t("Lifted the ban of {target}", { target: ban.target }));
    await load();
  };

  const add = (target) => addBanDialog({ target, nodes: manual.nodes, onDone: load });
  const edit = (ban) => editBanDialog({ ban, nodes: manual.nodes, onDone: load });

  function drawManual() {
    manualList.replaceChildren(
      manual.bans.length === 0
        ? empty(t("No manual bans"), t("Bans added here are kept in state/bans.json and pushed to every node."))
        : table(
            [
              { title: t("Address or subnet"), mono: true, cell: (ban) => ban.target },
              { title: t("Note"), cell: (ban) => ban.note || el("span.hint", t("None")) },
              { title: t("By"), cell: (ban) => creatorName(null, ban) },
              { title: t("Where"), cell: (ban) => scopeName(ban.scope) },
              { title: t("Ends"), cell: (ban) => expiryName(ban) },
              {
                title: "",
                cell: (ban) =>
                  el(
                    "div.row-actions",
                    button(t("Change"), () => edit(ban), { name: "bx-edit" }),
                    button(t("Lift"), () => removeListed(ban), { name: "bx-x" }),
                  ),
              },
            ],
            manual.bans,
            { rowKey: (ban) => ban.target },
          ),
    );
  }

  // The lists can hold a thousand bans per node, so they are drawn only while they are open.
  function drawBans() {
    if (tabs.active !== "bans") return;
    drawManual();
    drawActive();
  }

  function drawState() {
    const failed = nodes.filter((node) => node.error);
    const enforced = nodes.some((node) => node.list?.enforced);
    const stale = nodes.filter((node) => !node.list?.enforced && node.list?.stale_maps);
    state.replaceChildren(
      ...stale.map((node) =>
        notice(
          "warn",
          t("{node} holds the maps of an earlier filter", { node: nodeName(node.node) }),
          t("ditchddos-xdp was reloaded after L7 started, so bans written now do not reach the running filter. Restart ditchddos on that node."),
        )),
      ...(enforced || stale.length
        ? []
        : [
              notice(
                "warn",
                t("XDP is not dropping packets"),
                t("Banned addresses are rejected with 403 at L7 instead, after their connections are accepted. Packets are only dropped while the XDP program is attached to an interface."),
              ),
            ]),
      ...failed.map((node) => notice("bad", t("{node} did not answer", { node: nodeName(node.node) }), node.error)),
    );
  }

  function drawActive() {
    const listed = manualByTarget();
    const rows = nodes.flatMap((node) =>
      (node.list?.bans ?? []).map((ban) => {
        const target = ban.prefix_len ? `${ban.ip}/${ban.prefix_len}` : ban.ip;
        return { ...ban, target, node: node.node, manual: listed.get(target) };
      }),
    );
    const total = nodes.reduce((sum, node) => sum + (node.list?.total ?? 0), 0);
    const shown = rows.filter((row) => row.target.includes(filter.trim()));
    const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
    page = Math.min(page, pages - 1);
    const first = page * PAGE_SIZE;
    const last = Math.min(shown.length, first + PAGE_SIZE);

    totals.textContent = shown.length < total
      ? t("Showing {shown} of {total} bans", { shown: count(shown.length), total: count(total) })
      : tn(total, "{n} active ban", "{n} active bans");

    bans.replaceChildren(
      shown.length === 0
        ? empty(filter ? t("No banned address matches") : t("No active bans"))
        : table(
            [
              {
                title: t("Address"),
                mono: true,
                cell: (row) => (row.prefix_len ? el("div", row.target, el("div.hint", t("every address in this network"))) : row.ip),
              },
              {
                title: t("Reason"),
                cell: (row) =>
                  el("div", REASONS[row.preset] ?? row.preset, el("div.hint", t("by {creator}", { creator: creatorName(row.creator, row.manual) }))),
              },
              {
                title: t("Note"),
                cell: (row) =>
                  row.manual
                    ? el("div", row.manual.note, el("div.hint", scopeName(row.manual.scope)))
                    : "",
              },
              { title: t("Time left"), cell: (row) => duration(row.remaining_secs) },
              { title: t("Dropped"), cell: (row) => compact(row.dropped_packets) },
              { title: t("Node"), cell: (row) => el("span.nowrap", nodeName(row.node)) },
              {
                title: "",
                cell: (row) =>
                  el(
                    "div.row-actions",
                    row.manual
                      ? button(t("Change"), () => edit(row.manual), { name: "bx-edit" })
                      : button(t("Ban by hand"), () => add(row.target), {
                          name: "bx-block",
                          title: t("Keep this address banned on every node, with a note"),
                        }),
                    button(t("Unban"), async () => {
                      if (row.manual) {
                        await removeListed(row.manual);
                        return;
                      }
                      await api.unban(row.ip);
                      toast(t("Unbanned {target}", { target: row.target }));
                      await load();
                    }),
                  ),
              },
            ],
            shown.slice(first, last),
            { rowKey: (row) => `${row.node} ${row.target}` },
          ),
      pages > 1
        ? el(
            "div.pager",
            el("span", t("{first} to {last} of {total}", { first: first + 1, last, total: shown.length })),
            button(t("Previous"), () => {
              page = Math.max(0, page - 1);
              drawActive();
            }, { name: "bx-chevron-left" }),
            button(t("Next"), () => {
              page = Math.min(pages - 1, page + 1);
              drawActive();
            }, { name: "bx-chevron-right" }),
          )
        : "",
    );
  }

  function drawDrops(series, xdp) {
    const filtering = (xdp?.nodes ?? []).some((node) => node.status?.loaded);
    if (!filtering && series.packets === 0) {
      dropsChart.replaceChildren(empty(t("No node filters with XDP"), t("Nodes started with --no-xdp drop nothing at L3; their bans are enforced at L7.")));
    } else if (series.times.length < 2) {
      dropsChart.replaceChildren(empty(t("Collecting"), t("The panel samples every node every 10 seconds; rates appear after two samples.")));
    } else {
      drawLines(dropsChart, {
        times: series.times,
        series: [{ name: t("Dropped packets"), color: ACTION_COLORS.fulldrop, values: series.total }],
        unit: t("packets per second"),
      });
    }
    const started = series.since && series.since > Date.now() / 1000 - hours * 3600
      ? t(" Sampling started {since}, when the panel did.", { since: ago(series.since) })
      : "";
    dropsNote.textContent = tn(series.packets, "{n} packet dropped {range}.{started}", "{n} packets dropped {range}.{started}", { range: inRange(hours), started });

    const lifetime = (xdp?.nodes ?? [])
      .filter((node) => node.status?.loaded)
      .map((node) => {
        const dropped = node.status.dropped.reduce((sum, entry) => sum + entry.packets, 0);
        const where = node.status.interfaces.length > 0 ? node.status.interfaces.join(", ") : t("no interface");
        return t("{node}: {dropped} since its maps were created, on {where}", { node: nodeName(node.node), dropped: compact(dropped), where });
      });
    const breakdown = series.by_preset.length > 0
      ? [dropsTable(series)]
      : filtering ? [empty(t("Nothing was dropped in this range"))] : [];
    dropsBreakdown.replaceChildren(...breakdown, ...lifetime.map((line) => el("p.hint", line)));
  }

  let xdp = null;
  const internalSlot = el("div");

  async function loadDrops() {
    try {
      drawDrops(await api.drops(hours), xdp);
    } catch (err) {
      dropsBreakdown.replaceChildren(notice("bad", t("Drop statistics could not be loaded"), err.message));
    }
  }

  async function loadXdp() {
    try {
      xdp = await api.xdp();
      if (stale) return;
      limits.update(xdp);
      synProxy.update(xdp);
      quic.update(xdp);
      trusted.update(xdp);
      const firewall = await api.firewall();
      if (stale) return;
      hostFirewall.update(firewall);
      services.update(firewall);
      await shield.load().catch(() => {});
      if (stale) return;
      await captures.load().catch(() => {});
      sets.replaceChildren(setsTable(xdp));
      const missing = xdp.nodes.some((node) => node.status && (node.status.interfaces ?? []).length === 0);
      interfaces.replaceChildren(interfacesTable(xdp), ...(missing ? [attachHelp()] : []));
    } catch (err) {
      if (!stale) limits.fail(err);
    }
  }

  async function load() {
    timer?.();
    try {
      [nodes, manual] = await Promise.all([api.bans(), api.manualBans(), loadXdp()]);
      if (stale) return;
      drawState();
      drawBans();
      await loadDrops();
    } catch (err) {
      if (!stale) state.replaceChildren(notice("bad", t("Bans could not be loaded"), err.message));
    } finally {
      if (!stale) timer = later(load, REFRESH_MS);
    }
  }

  const tabs = paneTabs([
    ["status", t("Status"), t("Where XDP runs on each node, what it loaded, and what it dropped.")],
    ["bans", t("Bans"), t("Addresses dropped on every node, by hand or by the WAF.")],
    ["policies", t("Drop policies"), t("Which kinds of packets are dropped: UDP reflection, ICMP and fragment floods, anomalies and listed networks.")],
    ["firewall", t("Host firewall"), t("Which inbound ports are open, and the filters of services besides the web stack.")],
    ["targets", t("Protected targets"), t("Servers behind this host, game and voice services, TCP state and packet signatures.")],
    ["limits", t("Thresholds & SYN flood"), t("Per-source packet limits, the SYN proxy, QUIC validation, and networks that skip them.")],
  ], params[0]);
  const top = el("div");
  const drawTitle = () => top.replaceChildren(tabs.active === "bans"
    ? header(t("Blocked addresses"), t("Everyone kept out of the whole server, by you or automatically. To block someone on one domain only, use that domain's Security rules."), button(t("Block an address"), () => add(""), { kind: "primary", name: "bx-plus" }))
    : header(t("Network firewall"), t("Packet filtering in the network driver (XDP), before traffic reaches the WAF. It stops floods that would overwhelm the server.")));
  drawTitle();
  const onTab = () => {
    drawTitle();
    drawBans();
  };
  window.addEventListener("tab-changed", onTab);
  root.append(top, state, ...tabs.nodes);
  tabs.pane("status").append(
    section(t("Interfaces"), t("The network interfaces the filter runs on. One is enough for it to work. Where it does not run, such as on a VPN tunnel, L7 checks bans itself."), interfaces),
    fold(
      t("Interfaces and lists in detail"),
      t("Interfaces that need no filter, and the IP sets each node loaded."),
      section(t("Internal interfaces"), null, internalSlot),
      section(t("Sets at L3"), t("What the last sync loaded on each node, and why any prefixes stayed out."), sets),
    ),
  );

  try {
    const settings = await api.settings();
    internalSlot.replaceChildren(internalInterfaces(settings.xdp));
    if (settings.trusted_proxies) {
      tabs.pane("status").append(
        notice(
          "info",
          t("Clients behind trusted proxies are banned at L7"),
          t("XDP sees only the proxy's address, so bans of clients that come through a trusted proxy are enforced with 403 at L7, on every request, whether or not XDP is attached."),
        ),
      );
    }
    tabs.pane("status").append(
      section(
        t("Dropped packets"),
        t("Sampled by the panel from every node, so the history stays when this page reloads."),
        segmented(String(hours), RANGES, (value) => {
          hours = Number(value);
          loadDrops();
        }, t("Time range")),
        dropsNote,
        dropsChart,
        dropsBreakdown,
      ),
    );
    tabs.pane("policies").append(presetsSection(settings.xdp));
  } catch (err) {
    tabs.pane("policies").append(notice("bad", t("Presets could not be loaded"), err.message));
  }

  tabs.pane("firewall").append(hostFirewall.node, services.node, captures.node);
  tabs.pane("targets").append(...shield.nodes);
  tabs.pane("limits").append(trusted.node, limits.node, synProxy.node, quic.node);
  tabs.pane("bans").append(
    section(
      t("Manual bans"),
      t("Kept by the panel with a note, and enforced on the nodes you pick until they end."),
      el(
        "div.table-tools",
        button(t("Add a ban"), () => add(""), { kind: "primary", name: "bx-plus" }),
        el("div.table-tools-end", button(t("Flush manual bans"), flushManual, { kind: "danger" })),
      ),
      manualList,
    ),
    section(
      t("Active bans"),
      t("Unbanning removes the address from every node."),
      el(
        "div.table-tools",
        input("", (value) => {
          filter = value;
          page = 0;
          drawActive();
        }, { placeholder: t("Find an address"), "aria-label": t("Find an address"), type: "search" }),
        totals,
        el(
          "div.table-tools-end",
          button(t("Flush WAF bans"), flush("ditchddos"), { kind: "danger" }),
          button(t("Flush rate-limit bans"), flush("ratelimit"), { kind: "danger" }),
        ),
      ),
      bans,
    ),
  );

  await load();
  return () => {
    stale = true;
    timer?.();
    window.removeEventListener("tab-changed", onTab);
    hostFirewall.stop();
  };
}
