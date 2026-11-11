import { api } from "../api.js";
import { addBanDialog, creatorName, editBanDialog, expiryName, scopeName } from "../bans.js";
import { ACTION_COLORS, drawLines } from "../charts.js";
import { el } from "../dom.js";
import { ago, compact, count, duration, rangeName } from "../format.js";
import { dropName } from "../presets.js";
import {
  button,
  confirmDialog,
  empty,
  failure,
  field,
  groupTitle,
  header,
  input,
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

const REFRESH_MS = 15_000;
const RANGES = [
  ["1", "1 hour"],
  ["24", "24 hours"],
  ["168", "7 days"],
];

const PRESETS = [
  ["preset_ditchddos", "Bans from the WAF", "Addresses from Block and ban rules."],
  ["preset_ratelimit", "Bans from rate limits", "Addresses over a hard limit."],
  ["preset_geoblock", "Geoblocking", "Country sets marked for L3 under IP sets."],
  ["preset_malicious", "Malicious networks", "Lists marked for L3 under IP sets."],
  ["preset_asn", "Networks by AS", "ASN sets marked to block at L3 under IP sets."],
  ["preset_anti_amp", "Anti-amplification", "UDP floods from DNS, NTP, SSDP and memcached reflectors."],
  ["preset_tls_anomaly", "TLS anomalies", "Malformed handshakes on port 443."],
  ["preset_quic_anomaly", "QUIC anomalies", "Undersized Initial packets on UDP port 443."],
  ["preset_synflood", "SYN floods", "Per-source SYN limit, and SYN-ACKs nobody asked for."],
  ["preset_icmp", "ICMP floods", "Metered pings and bogus messages. Path MTU discovery always passes."],
  ["preset_fragment", "Fragment attacks", "Tiny and overlapping fragments, and a per-source limit."],
  ["preset_l4_anomaly", "Protocol anomalies", "Impossible TCP flags and malformed headers."],
  ["preset_byte_rate", "Bandwidth limit", "Bytes per second from one source."],
];

const REASONS = {
  ditchddos: "WAF ban",
  ratelimit: "Rate limit",
  manual: "Manual",
};

const SET_KINDS = {
  manual: "Blocked by hand",
  uptime: "Uptime monitors",
  malicious: "Malicious networks",
  geoip: "Country",
  asn: "Networks by AS",
  asn_pass: "Let through by AS",
  geoip_pass: "Country let through",
  malicious_pass: "Network let through",
};

function presetsSection(settings) {
  return section(
    "Presets",
    "Turning one off stops its blocking on every node.",
    el(
      "div.toggle-list",
      PRESETS.map(([key, label, hint]) =>
        toggle(settings[key], async (value) => {
          settings[key] = value;
          try {
            await api.updatePresets(settings);
            toast(`${label} ${value ? "on" : "off"}`);
          } catch (err) {
            failure(err);
          }
        }, label, hint),
      ),
    ),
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
      { title: "Preset", cell: (row) => dropName(row.preset) },
      { title: "All nodes", cell: (row) => compact(row.packets) },
      ...(nodes.length > 1
        ? nodes.map((node) => ({ title: node, cell: (row) => compact(row.nodes[node]) }))
        : []),
    ],
    rows,
    { rowKey: (row) => row.preset },
  );
}

function setProblems(set) {
  const parts = [];
  if (set.too_broad) parts.push(`${count(set.too_broad)} too broad`);
  if (set.shadowed) parts.push(`${count(set.shadowed)} named by an earlier set`);
  if (set.kept_foreign) parts.push(`${count(set.kept_foreign)} left to an entry added with ditchddos-xdp`);
  if (set.not_loaded) parts.push(`${count(set.not_loaded)} did not fit in the map`);
  return parts.join(", ");
}

function setState(set) {
  if (set.missing) return statusDot("bad", "No set with this name");
  if (!set.preset_enabled) return statusDot("idle", "Preset off");
  if (set.error) return statusDot("bad", "Unreadable, kept as loaded");
  if (set.not_loaded) return statusDot("bad", "Map full");
  if (set.too_broad || set.kept_foreign) return statusDot("warn", "Partly loaded");
  return statusDot("good", "Loaded");
}

function setsTable(xdp) {
  const rows = xdp.nodes.flatMap((node) =>
    (node.status?.sync?.sets ?? [])
      .filter((set) => set.kind !== "manual" || set.prefixes > 0)
      .map((set) => ({ ...set, node: node.node, at: node.status.sync.at })),
  );
  if (rows.length === 0) {
    return empty("No set goes to XDP", "Mark country or malicious sets for L3 under IP sets.");
  }
  return table(
    [
      { title: "Set", cell: (row) => el("div", el("strong", row.name), el("div.hint", SET_KINDS[row.kind])) },
      { title: "Node", cell: (row) => el("div", row.node, el("div.hint", `synced ${ago(row.at)}`)) },
      { title: "State", cell: (row) => setState(row) },
      { title: "Prefixes", cell: (row) => count(row.prefixes) },
      { title: "At L3", cell: (row) => count(row.loaded) },
      { title: "Left out", cell: (row) => row.error ?? setProblems(row) },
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
      nodesBox.replaceChildren(empty("No SYN proxy telemetry yet", "Attach ditchddos-xdp to an interface to see SYN proxy status."));
      return;
    }
    nodesBox.replaceChildren(
      table(
        [
          { title: "Node", cell: (n) => el("strong", n.node) },
          {
            title: "Active state",
            cell: (n) => {
              const sp = n.status?.synproxy;
              if (!sp) return statusDot("warn", `Missing maps: ${(n.status?.missing_maps ?? []).join(", ")}`);
              return sp.active
                ? statusDot("good", `Active (${sp.mode})`)
                : statusDot("idle", `Standby (${sp.mode})`);
            },
          },
          {
            title: "Kernel support",
            cell: (n) => {
              const sp = n.status?.synproxy;
              if (!sp) return "Unknown";
              return sp.kernel_support
                ? statusDot("good", "Full SYN proxy (6.9+ & TC attached)")
                : statusDot("warn", "Budget-only fallback");
            },
          },
          { title: "Validated sources", cell: (n) => count(n.status?.synproxy?.validated_sources ?? 0) },
          { title: "SYN-ACKs sent", cell: (n) => compact(n.status?.synproxy?.synacks_sent ?? 0) },
          { title: "Budget drops", cell: (n) => compact(n.status?.synproxy?.budget_drops ?? 0) },
          { title: "Protected ports", mono: true, cell: (n) => (n.status?.synproxy?.ports ?? []).join(", ") || "None" },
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
    });
    const set = (key) => (val) => { draft[key] = val; };
    body.replaceChildren(
      el(
        "div.field-grid",
        field("Mode", select(draft.mode ?? "auto", [
          ["off", "Off"],
          ["auto", "Automatic (activates on SYN flood or Under Attack)"],
          ["on", "Always on"],
        ], set("mode"))),
        field("Auto activate above (SYNs/s)", numberInput(draft.auto_above_pps, set("auto_above_pps"))),
        field("Sustained for (seconds)", numberInput(draft.auto_after_secs, set("auto_after_secs"), { min: 1 })),
        field("Turn off after calm (seconds)", numberInput(draft.auto_off_after_secs, set("auto_off_after_secs"), { min: 1 })),
        field("SYN-ACK budget (per second)", numberInput(draft.synack_max_pps, set("synack_max_pps"))),
        field("SYN-ACK burst", numberInput(draft.synack_burst, set("synack_burst"))),
        field("Validated source TTL (seconds)", numberInput(draft.validated_ttl_secs, set("validated_ttl_secs"), { min: 60 })),
      ),
      button("Save SYN proxy settings", async () => {
        const saved = await api.updateSynProxy(draft);
        toast("Saved SYN proxy settings");
        update(saved, true);
      }, { kind: "primary", name: "bx-save" }),
      el("h3.subhead", "Nodes"),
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
      "SYN proxy",
      "Answers SYNs with syncookies in XDP, completes handshakes at TC ingress via bpf_sk_assign_tcp_reqsk, lets validated sources bypass cookies, and caps outbound SYN-ACKs.",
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
      nodesBox.replaceChildren(empty("No QUIC XDP telemetry yet"));
      return;
    }
    nodesBox.replaceChildren(
      table(
        [
          { title: "Node", cell: (n) => el("strong", n.node) },
          {
            title: "State",
            cell: (n) => {
              const q = n.status.quic;
              if (!q.enabled) return statusDot("idle", "Disabled");
              return q.keyed ? statusDot("good", "Validating CIDs") : statusDot("warn", "Waiting for CID key");
            },
          },
          { title: "Ports", mono: true, cell: (n) => (n.status.quic.ports ?? []).join(", ") || "None" },
          { title: "Initial rate", cell: (n) => `${count(n.status.quic.initial_pps)}/s (burst ${count(n.status.quic.initial_burst)})` },
          { title: "Unknown-version rate", cell: (n) => `${count(n.status.quic.unknown_version_pps)}/s (burst ${count(n.status.quic.unknown_version_burst)})` },
          {
            title: "Key age",
            cell: (n) => (n.status.quic.key_age_secs !== null && n.status.quic.key_age_secs !== undefined
              ? duration(n.status.quic.key_age_secs)
              : "Not keyed"),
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
    });
    const set = (key) => (val) => { draft[key] = val; };
    body.replaceChildren(
      toggle(Boolean(draft.enabled), set("enabled"), "Validate QUIC packets in XDP"),
      el(
        "div.field-grid",
        field("Initial rate per source (packets/s)", numberInput(draft.initial_pps, set("initial_pps"))),
        field("Initial burst", numberInput(draft.initial_burst, set("initial_burst"))),
        field("Unknown-version rate (packets/s)", numberInput(draft.unknown_version_pps, set("unknown_version_pps"))),
        field("Unknown-version burst", numberInput(draft.unknown_version_burst, set("unknown_version_burst"))),
      ),
      button("Save QUIC validation settings", async () => {
        const saved = await api.updateQuicXdp(draft);
        toast("Saved QUIC validation settings");
        update(saved, true);
      }, { kind: "primary", name: "bx-save" }),
      el("h3.subhead", "Nodes"),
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
      "QUIC validation",
      "Checks short-header and Handshake connection IDs against the rotating SipHash-2-4 key in XDP, drops UDP garbage on QUIC ports, and meters Initial packets per source.",
      body,
    ),
    update,
  };
}

function interfacesTable(xdp) {
  const rows = xdp?.nodes ?? [];
  if (rows.length === 0) return empty("No node reports XDP");
  return table(
    [
      { title: "Node", cell: (node) => el("strong", node.node) },
      {
        title: "Program",
        cell: (node) => node.error
          ? statusDot("bad", node.error)
          : node.status?.loaded
            ? statusDot("good", "Loaded")
            : statusDot("idle", "Not loaded"),
      },
      {
        title: "Interfaces",
        mono: true,
        cell: (node) => (node.status?.interfaces?.length ? node.status.interfaces.join(", ") : el("span.hint", "None attached")),
      },
      {
        title: "Dropped since maps were created",
        cell: (node) => (node.status?.loaded ? compact(node.status.dropped.reduce((sum, entry) => sum + entry.packets, 0)) : ""),
      },
    ],
    rows,
    { rowKey: (node) => node.node },
  );
}

export async function render(root) {
  let filter = "";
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

  const manualByTarget = () => new Map(manual.bans.map((ban) => [ban.target, ban]));

  const flush = (preset) => async () => {
    const sure = await confirmDialog({
      title: `Remove all ${REASONS[preset].toLowerCase()} bans?`,
      body: "Every address banned this way is let back in on every node.",
      action: "Remove bans",
    });
    if (!sure) return;
    const { removed } = await api.flushPreset(preset);
    toast(`Removed ${count(removed)} bans`);
    await load();
  };

  const flushManual = async () => {
    const sure = await confirmDialog({
      title: "Remove every manual ban?",
      body: "This empties the list, lifts its subnets, and lifts addresses banned with ditchddos-xdp ban, on every node.",
      action: "Remove manual bans",
    });
    if (!sure) return;
    const { removed, listed } = await api.flushPreset("manual");
    toast(`Removed ${count(listed)} listed bans and ${count(removed)} addresses`);
    await load();
  };

  const removeListed = async (ban) => {
    await api.removeBan(ban.target);
    toast(`Lifted the ban of ${ban.target}`);
    await load();
  };

  const add = (target) => addBanDialog({ target, nodes: manual.nodes, onDone: load });
  const edit = (ban) => editBanDialog({ ban, nodes: manual.nodes, onDone: load });

  function drawManual() {
    manualList.replaceChildren(
      manual.bans.length === 0
        ? empty("No manual bans", "Bans added here are kept in state/bans.json and pushed to every node.")
        : table(
            [
              { title: "Address or subnet", mono: true, cell: (ban) => ban.target },
              { title: "Note", cell: (ban) => ban.note || el("span.hint", "None") },
              { title: "By", cell: (ban) => creatorName(null, ban) },
              { title: "Where", cell: (ban) => scopeName(ban.scope) },
              { title: "Ends", cell: (ban) => expiryName(ban) },
              {
                title: "",
                cell: (ban) =>
                  el(
                    "div.row-actions",
                    button("Change", () => edit(ban), { name: "bx-edit" }),
                    button("Lift", () => removeListed(ban), { name: "bx-x" }),
                  ),
              },
            ],
            manual.bans,
            { rowKey: (ban) => ban.target },
          ),
    );
  }

  function draw() {
    const failed = nodes.filter((node) => node.error);
    const listed = manualByTarget();
    const rows = nodes.flatMap((node) =>
      (node.list?.bans ?? []).map((ban) => {
        const target = ban.prefix_len ? `${ban.ip}/${ban.prefix_len}` : ban.ip;
        return { ...ban, target, node: node.node, manual: listed.get(target) };
      }),
    );
    const total = nodes.reduce((sum, node) => sum + (node.list?.total ?? 0), 0);
    const enforced = nodes.some((node) => node.list?.enforced);
    const shown = rows.filter((row) => row.target.includes(filter.trim()));

    state.replaceChildren(
      ...(enforced
        ? []
        : [
            notice(
              "warn",
              "XDP is not dropping packets",
              "Banned addresses are rejected with 403 at L7 instead, after their connections are accepted. Packets are only dropped while the XDP program is attached to an interface.",
            ),
          ]),
      ...failed.map((node) => notice("bad", `${node.node} did not answer`, node.error)),
    );

    totals.textContent = shown.length < total
      ? `Showing ${count(shown.length)} of ${count(total)} bans`
      : `${count(total)} active bans`;

    bans.replaceChildren(
      shown.length === 0
        ? empty(filter ? "No banned address matches" : "No active bans")
        : table(
            [
              {
                title: "Address",
                mono: true,
                cell: (row) => (row.prefix_len ? el("div", row.target, el("div.hint", "every address in this network")) : row.ip),
              },
              {
                title: "Reason",
                cell: (row) =>
                  el("div", REASONS[row.preset] ?? row.preset, el("div.hint", `by ${creatorName(row.creator, row.manual)}`)),
              },
              {
                title: "Note",
                cell: (row) =>
                  row.manual
                    ? el("div", row.manual.note, el("div.hint", scopeName(row.manual.scope)))
                    : "",
              },
              { title: "Time left", cell: (row) => duration(row.remaining_secs) },
              { title: "Dropped", cell: (row) => compact(row.dropped_packets) },
              { title: "Node", cell: (row) => el("span.nowrap", row.node) },
              {
                title: "",
                cell: (row) =>
                  el(
                    "div.row-actions",
                    row.manual
                      ? button("Change", () => edit(row.manual), { name: "bx-edit" })
                      : button("Ban by hand", () => add(row.target), {
                          name: "bx-block",
                          title: "Keep this address banned on every node, with a note",
                        }),
                    button("Unban", async () => {
                      if (row.manual) {
                        await removeListed(row.manual);
                        return;
                      }
                      await api.unban(row.ip);
                      toast(`Unbanned ${row.target}`);
                      await load();
                    }),
                  ),
              },
            ],
            shown,
            { rowKey: (row) => `${row.node} ${row.target}` },
          ),
    );
  }

  function drawDrops(series, xdp) {
    const filtering = (xdp?.nodes ?? []).some((node) => node.status?.loaded);
    if (!filtering && series.packets === 0) {
      dropsChart.replaceChildren(empty("No node filters with XDP", "Nodes started with --no-xdp drop nothing at L3; their bans are enforced at L7."));
    } else if (series.times.length < 2) {
      dropsChart.replaceChildren(empty("Collecting", "The panel samples every node every 10 seconds; rates appear after two samples."));
    } else {
      drawLines(dropsChart, {
        times: series.times,
        series: [{ name: "Dropped packets", color: ACTION_COLORS.fulldrop, values: series.total }],
        unit: "packets per second",
      });
    }
    const started = series.since && series.since > Date.now() / 1000 - hours * 3600
      ? ` Sampling started ${ago(series.since)}, when the panel did.`
      : "";
    dropsNote.textContent = `${count(series.packets)} packets dropped in the last ${rangeName(hours)}.${started}`;

    const lifetime = (xdp?.nodes ?? [])
      .filter((node) => node.status?.loaded)
      .map((node) => {
        const dropped = node.status.dropped.reduce((sum, entry) => sum + entry.packets, 0);
        const where = node.status.interfaces.length > 0 ? node.status.interfaces.join(", ") : "no interface";
        return `${node.node}: ${compact(dropped)} since its maps were created, on ${where}`;
      });
    const breakdown = series.by_preset.length > 0
      ? [dropsTable(series)]
      : filtering ? [empty("Nothing was dropped in this range")] : [];
    dropsBreakdown.replaceChildren(...breakdown, ...lifetime.map((line) => el("p.hint", line)));
  }

  let xdp = null;

  async function loadDrops() {
    try {
      drawDrops(await api.drops(hours), xdp);
    } catch (err) {
      dropsBreakdown.replaceChildren(notice("bad", "Drop statistics could not be loaded", err.message));
    }
  }

  async function loadXdp() {
    try {
      xdp = await api.xdp();
      if (stale) return;
      limits.update(xdp);
      synProxy.update(xdp);
      quic.update(xdp);
      sets.replaceChildren(setsTable(xdp));
      interfaces.replaceChildren(interfacesTable(xdp));
    } catch (err) {
      if (!stale) limits.fail(err);
    }
  }

  async function load() {
    clearTimeout(timer);
    try {
      [nodes, manual] = await Promise.all([api.bans(), api.manualBans(), loadXdp()]);
      if (stale) return;
      draw();
      drawManual();
      await loadDrops();
    } catch (err) {
      if (!stale) state.replaceChildren(notice("bad", "Bans could not be loaded", err.message));
    } finally {
      if (!stale) timer = setTimeout(load, REFRESH_MS);
    }
  }

  root.append(
    header("XDP filtering", "Packet filtering in the network driver, before traffic reaches the WAF: interfaces, drop policies, SYN flood protection, thresholds and bans."),
    state,
    groupTitle("Interfaces and maps"),
    section("Interfaces", "Where each node's XDP program is attached. Attach it with ditchddos-xdp attach, or the templated systemd unit.", interfaces),
    section("Sets at L3", "What the last sync loaded on each node, and why any prefixes stayed out.", sets),
  );

  try {
    const settings = await api.settings();
    if (settings.trusted_proxies) {
      root.append(
        notice(
          "info",
          "Clients behind trusted proxies are banned at L7",
          "XDP sees only the proxy's address, so bans of clients that come through a trusted proxy are enforced with 403 at L7, on every request, whether or not XDP is attached.",
        ),
      );
    }
    root.append(
      groupTitle("Traffic dropped"),
      section(
        "Dropped packets",
        "Sampled by the panel from every node, so the history stays when this page reloads.",
        segmented(String(hours), RANGES, (value) => {
          hours = Number(value);
          loadDrops();
        }, "Time range"),
        dropsNote,
        dropsChart,
        dropsBreakdown,
      ),
      groupTitle("Drop policies", "Which kinds of packets are dropped: UDP reflection, ICMP and fragment floods, anomalies and listed networks."),
      presetsSection(settings.xdp),
    );
  } catch (err) {
    root.append(notice("bad", "Presets could not be loaded", err.message));
  }

  root.append(
    groupTitle("Thresholds and SYN flood protection"),
    limits.node,
    synProxy.node,
    quic.node,
    groupTitle("Bans"),
    section(
      "Manual bans",
      "Kept by the panel with a note, and enforced on the nodes you pick until they end.",
      el(
        "div.table-tools",
        button("Add a ban", () => add(""), { kind: "primary", name: "bx-plus" }),
        el("div.table-tools-end", button("Flush manual bans", flushManual, { kind: "danger" })),
      ),
      manualList,
    ),
    section(
      "Active bans",
      "Unbanning removes the address from every node.",
      el(
        "div.table-tools",
        input("", (value) => {
          filter = value;
          draw();
        }, { placeholder: "Find an address", "aria-label": "Find an address", type: "search" }),
        totals,
        el(
          "div.table-tools-end",
          button("Flush WAF bans", flush("ditchddos"), { kind: "danger" }),
          button("Flush rate-limit bans", flush("ratelimit"), { kind: "danger" }),
        ),
      ),
      bans,
    ),
  );

  await load();
  return () => {
    stale = true;
    clearTimeout(timer);
  };
}
