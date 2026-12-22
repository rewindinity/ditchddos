import { api } from "../api.js";
import { el } from "../dom.js";
import { bytes, compact, dateTime } from "../format.js";
import { dropName } from "../presets.js";
import {
  advanced,
  button,
  confirmDialog,
  empty,
  failure,
  field,
  formDialog,
  input,
  linesInput,
  notice,
  numberInput,
  pill,
  section,
  segmented,
  select,
  table,
  toast,
  toggle,
} from "../ui.js";
import { t } from "../i18n.js";

const SERVICES = {
  source: t("Other Source games, A2S queries"),
  cs2: "Counter-Strike 2",
  csgo: "CS:GO",
  scpsl: "SCP: Secret Laboratory",
  fivem: "FiveM",
  fivem_tcp: "FiveM (TCP)",
  minecraft: "Minecraft Java",
  raknet: t("Minecraft Bedrock before 26.60 (RakNet)"),
  webrtc: t("Minecraft Bedrock from 26.60 (WebRTC)"),
  teamspeak: "TeamSpeak 3",
  openvpn: "OpenVPN",
  mumble: "Mumble",
  sip: "SIP",
  wireguard: "WireGuard",
  quic: "QUIC",
  dns: "DNS (UDP)",
  dns_tcp: "DNS (TCP)",
  tls: "TLS",
  http: "HTTP",
  redis: "Redis",
  rdp: "RDP (TCP)",
  rdp_udp: "RDP (UDP)",
  tcp: t("Any TCP service"),
  udp: t("Any UDP service"),
};

const SERVICE_GROUPS = [
  [t("Games and voice"), ["cs2", "csgo", "source", "scpsl", "fivem", "minecraft", "raknet", "webrtc", "teamspeak", "mumble"]],
  ["TCP", ["dns_tcp", "tls", "http", "redis", "rdp", "tcp"]],
  ["UDP", ["dns", "wireguard", "openvpn", "quic", "rdp_udp", "sip", "udp"]],
];

const SERVICE_PORTS = {
  source: "27015", cs2: "27015", csgo: "27015", scpsl: "7777", fivem: "30120", minecraft: "25565",
  raknet: "19132", webrtc: "19132", teamspeak: "9987", mumble: "64738", dns: "53", dns_tcp: "53",
  tls: "443", http: "80", redis: "6379", rdp: "3389", rdp_udp: "3389", wireguard: "51820",
  openvpn: "1194", quic: "443", sip: "5060",
};

const REASONS = {
  shape: t("Malformed"),
  rate: t("Over the rate"),
  source: t("Unknown source"),
  reflection: t("Reflected responses"),
};

const MATCH_PROTOS = [
  ["", t("Every protocol")],
  ["tcp", "TCP"],
  ["udp", "UDP"],
  ["tcp_udp", "TCP + UDP"],
];

const LIMITS = [
  ["pps", t("Packets per second, one source")],
  ["pps_burst", t("Packet burst")],
  ["rate_bytes", t("Bytes per second, one source")],
  ["rate_burst", t("Byte burst")],
  ["syn_pps", t("SYNs per second, one source")],
  ["syn_burst", t("SYN burst")],
  ["icmp_pps", t("ICMP packets per second, one source")],
  ["icmp_burst", t("ICMP burst")],
  ["auto_ban_after", t("Ban after this many drops")],
  ["auto_ban_secs", t("Ban length (seconds)")],
];

const SIGNATURE_PARTS = {
  proto: t("Protocol"),
  tcp_flags: t("TCP flags"),
  ttl: "TTL",
  length: t("Length"),
  window: t("TCP window"),
  source_port: t("Source port"),
  dest_port: t("Destination port"),
  payload: t("First bytes"),
};

const words = (text) => text.split(/[\s,]+/).map((part) => part.trim()).filter(Boolean);
const matchText = (match) =>
  [match.network, match.proto && match.proto.replace("_", "+").toUpperCase(), match.ports?.length && match.ports.join(", ")].filter(Boolean).join(" ");
const percent = (share) => (share === null || share === undefined ? "—" : `${(share * 100).toFixed(1)} %`);

function matchesEditor(target) {
  const list = el("div.field-stack");
  function draw() {
    list.replaceChildren(
      ...target.matches.map((match, index) =>
        el(
          "div.field-grid",
          field(t("Address or network"), input(match.network, (value) => { match.network = value.trim(); }, { class: "input mono", placeholder: "192.0.2.10" })),
          field(t("Protocol"), select(match.proto ?? "", MATCH_PROTOS, (value) => {
            if (value) match.proto = value;
            else delete match.proto;
          })),
          field(t("Ports"), input((match.ports ?? []).join(", "), (value) => { match.ports = words(value); }, { class: "input mono", placeholder: t("Every port") })),
          target.matches.length > 1 ? button(t("Remove"), () => {
            target.matches.splice(index, 1);
            draw();
          }, { name: "bx-x" }) : "",
        ),
      ),
      button(t("Add a network"), () => {
        target.matches.push({ network: "" });
        draw();
      }, { name: "bx-plus" }),
    );
  }
  draw();
  return list;
}

export function sourcesEditor(target, key, label) {
  target[key] ??= {};
  const sources = target[key];
  return el(
    "div",
    el("h3.subhead", label),
    el(
      "div.field-grid",
      field(t("Networks"), linesInput(sources.networks ?? [], (values) => { sources.networks = values; }, { class: "input mono", rows: 3, placeholder: "198.51.100.0/24" })),
      field(t("Countries"), input((sources.countries ?? []).join(", "), (value) => { sources.countries = words(value).map((code) => code.toUpperCase()); }, { class: "input mono", placeholder: "PL, DE" })),
      field(t("Networks by AS"), input((sources.asns ?? []).join(", "), (value) => { sources.asns = words(value); }, { class: "input mono", placeholder: "AS64500, group:hosting" })),
    ),
  );
}

function targetDialog(view, index, save) {
  const target = structuredClone(view.targets?.[index] ?? { name: "", matches: [{ network: "" }] });
  target.limits ??= {};
  target.presets ??= {};
  formDialog({
    title: index === undefined ? t("Add a protected target") : t("Change {name}", { name: target.name }),
    intro: t("An address, a network or a port of this host or of a server behind it. Its settings replace the host's for the traffic it covers."),
    fields: [
      field(t("Name"), input(target.name, (value) => { target.name = value; }, { required: true, maxlength: 64 })),
      matchesEditor(target),
      toggle(target.observe, (value) => { target.observe = value; }, t("Only observe"), t("Counts what would be dropped and lets it pass.")),
      toggle(target.syn_reset, (value) => { target.syn_reset = value; }, t("SYN proxy for forwarded traffic"),
        t("Under a SYN flood a new client is checked with a cookie, and its first connection is reset once. For servers behind this host.")),
      advanced(
        t("Limits"),
        el("p.hint", t("Empty uses the host's value.")),
        el(
          "div.field-grid",
          LIMITS.map(([key, label]) =>
            field(label, input(target.limits[key] ?? "", (value) => {
              if (value.trim() === "") delete target.limits[key];
              else target.limits[key] = Number(value);
            }, { type: "number", min: 0, class: "input input-number", placeholder: String(view.defaults.limits[key] ?? "") })),
          ),
        ),
      ),
      advanced(
        t("Sources"),
        sourcesEditor(target, "deny", t("Block")),
        sourcesEditor(target, "allow", t("Let through")),
        el("p.hint", t("The most specific entry decides. Countries and AS networks need their sets loaded under IP sets.")),
        toggle(target.allow_only, (value) => { target.allow_only = value; }, t("Only sources let through may connect")),
        toggle(target.ignore_host_lists, (value) => { target.ignore_host_lists = value; }, t("Ignore the host's country and network lists"), t("Bans still apply.")),
      ),
      advanced(
        t("Presets"),
        el(
          "div.field-grid",
          view.target_presets.map((preset) =>
            field(dropName(preset), select(
              target.presets[preset] === undefined ? "" : String(target.presets[preset]),
              [["", t("As on the host")], ["true", t("On")], ["false", t("Off")]],
              (value) => {
                if (value === "") delete target.presets[preset];
                else target.presets[preset] = value === "true";
              },
            )),
          ),
        ),
        toggle(target.skip_tcp_state, (value) => { target.skip_tcp_state = value; }, t("Skip the TCP state filter"), t("For traffic whose replies leave through another router.")),
      ),
    ],
    submit: t("Save"),
    onSubmit: async () => {
      const targets = structuredClone(view.targets ?? []);
      if (index === undefined) targets.push(target);
      else targets[index] = target;
      await save({ targets }, t("Saved the target"));
    },
  });
}

function targetsTable(view, save) {
  const stats = Object.fromEntries((view.status?.targets ?? []).map((entry) => [entry.name, entry]));
  const rows = (view.targets ?? []).map((target, index) => ({ target, index, stats: stats[target.name] }));
  if (rows.length === 0) {
    return empty(t("No protected targets yet"), t("Without one, every address behind this host shares the host's limits."));
  }
  return table(
    [
      { title: t("Name"), cell: ({ target }) => target.name },
      { title: t("Covers"), mono: true, cell: ({ target }) => el("div", target.matches.map((match) => el("div", matchText(match)))) },
      { title: t("Mode"), cell: ({ target }) => (target.observe ? pill("warn", t("Observes")) : pill("good", t("Filters"))) },
      { title: t("Passed"), cell: ({ stats: entry }) => (entry ? el("div", compact(entry.passed_packets), el("div.hint", bytes(entry.passed_bytes))) : "—") },
      { title: t("Dropped"), cell: ({ stats: entry }) => (entry ? el("div", compact(entry.dropped_packets), el("div.hint", bytes(entry.dropped_bytes))) : "—") },
      {
        title: "",
        cell: ({ target, index }) => el(
          "div.row-actions",
          button("", () => targetDialog(view, index, save), { name: "bx-edit", title: t("Change") }),
          button("", async () => {
            const sure = await confirmDialog({ title: t("Delete this target?"), body: target.name, action: t("Delete") });
            if (sure) await save({ targets: view.targets.filter((_, at) => at !== index) }, t("Deleted the target"));
          }, { name: "bx-trash", title: t("Delete") }),
        ),
      },
    ],
    rows,
    { rowKey: ({ target }) => target.name },
  );
}

function servicesForm(view, save) {
  const draft = structuredClone(view.services ?? { entries: [] });
  draft.rates ??= {};
  const ports = Object.fromEntries(Object.keys(view.defaults.services).map((name) => [
    name,
    draft.entries.filter((entry) => entry.service === name).flatMap((entry) => entry.ports).join(", "),
  ]));
  const rateField = (name, key, label) => {
    const defaults = view.defaults.services[name].rates;
    return field(label, input(draft.rates[name]?.[key] ?? "", (value) => {
      const own = draft.rates[name] ?? { ...defaults };
      if (value.trim() === "") own[key] = defaults[key];
      else own[key] = Number(value);
      draft.rates[name] = own;
    }, { type: "number", min: 0, step: key === "rate" ? "any" : 1, class: "input input-number", placeholder: String(defaults[key]) }));
  };
  const drops = view.status?.service_drops ?? [];
  return el(
    "div",
    SERVICE_GROUPS.flatMap(([title, names]) => [el("h3.subhead", title), el("div.field-groups", names.map((name) => el(
      "div.field-stack",
      field(
        SERVICES[name] ?? name,
        input(ports[name], (value) => { ports[name] = value; }, { class: "input mono", placeholder: t("Ports, such as {ports}", { ports: SERVICE_PORTS[name] ?? "9000, 30000-30010" }) }),
        name === "raknet" ? t("Bedrock servers from 26.60 no longer speak RakNet: use WebRTC for them.") : null,
      ),
      advanced(
        t("Rates"),
        el(
          "div.field-grid",
          rateField(name, "rate", t("Queries or connections per second, one source")),
          rateField(name, "burst", t("Burst")),
          rateField(name, "packets", t("Packets per second, one source")),
          rateField(name, "packets_burst", t("Packet burst")),
          rateField(name, "total", t("Queries or connections per second, in total")),
          rateField(name, "total_burst", t("Total burst")),
        ),
      ),
    )))]),
    button(t("Save service filters"), async () => {
      draft.entries = Object.entries(ports)
        .map(([service, text]) => ({ service, ports: words(text) }))
        .filter((entry) => entry.ports.length > 0);
      const unused = draft.entries.length === 0 && !view.services;
      await save({ services: unused ? null : draft }, t("Saved service filters"));
    }, { kind: "primary", name: "bx-save" }),
    el("h3.subhead", t("Refused on this node")),
    drops.length === 0
      ? empty(t("Nothing refused yet"))
      : table(
        [
          { title: t("Service"), cell: (row) => SERVICES[row.service] ?? row.service },
          { title: t("Reason"), cell: (row) => REASONS[row.reason] ?? row.reason },
          { title: t("Packets"), cell: (row) => compact(row.packets) },
        ],
        drops,
        { rowKey: (row) => `${row.service} ${row.reason}` },
      ),
  );
}

function tcpStateForm(view, save) {
  const draft = structuredClone(view.tcp_state ?? view.defaults.tcp_state);
  const running = view.status?.tcp_state;
  return el(
    "div",
    draft.mode === "on" && running === "observe"
      ? notice("info", t("Learning the connections that exist"), t("Nothing is dropped until the learning time is over."))
      : "",
    view.status && !view.status.flows_ready
      ? notice("warn", t("Forwarded connections are not recorded"), t("The TC programs of ditchddos-l3 are not attached, so only traffic to this host itself is judged."))
      : "",
    field(t("Mode"), segmented(draft.mode, [["off", t("Off")], ["observe", t("Only observe")], ["on", t("Drop")]], (value) => { draft.mode = value; }, t("Mode")),
      t("Observe first when replies may leave through another router: this host then never sees the connection.")),
    advanced(
      t("Advanced settings"),
      el(
        "div.field-grid",
        field(t("Unknown packets let through per second"), numberInput(draft.unknown_pps, (value) => { draft.unknown_pps = value; })),
        field(t("Burst"), numberInput(draft.unknown_burst, (value) => { draft.unknown_burst = value; })),
        field(t("Silent connections stay known for (seconds)"), numberInput(draft.flow_idle_secs, (value) => { draft.flow_idle_secs = value; }, { min: 60 })),
        field(t("Learning time (seconds)"), numberInput(draft.learn_secs, (value) => { draft.learn_secs = value; })),
      ),
    ),
    button(t("Save"), () => save({ tcp_state: draft }, t("Saved the TCP state filter")), { kind: "primary", name: "bx-save" }),
  );
}

function signaturesForm(view, save, refresh) {
  const draft = structuredClone(view.signatures ?? view.defaults.signatures);
  const rows = view.status?.signatures ?? [];
  const change = (action, id) => async () => {
    await action(id);
    await refresh();
  };
  return el(
    "div",
    field(t("Mode"), segmented(draft.mode, [["off", t("Off")], ["suggest", t("Suggest")], ["enforce", t("Drop automatically")]], (value) => { draft.mode = value; }, t("Mode")),
      t("A signature drops by itself only when enough normal traffic of the same kind was seen to know it would not be hit.")),
    field(t("Keep after the attack (seconds)"), numberInput(draft.linger_secs, (value) => { draft.linger_secs = value; }, { max: 86400 })),
    button(t("Save"), () => save({ signatures: draft }, t("Saved packet signatures")), { kind: "primary", name: "bx-save" }),
    rows.length === 0
      ? empty(t("No packet signatures"), t("While a flood lasts, what its packets share and normal ones lack becomes a signature here."))
      : table(
        [
          { title: t("Matches"), mono: true, cell: (row) => el("div", row.parts.map(([name, value]) => el("div", `${SIGNATURE_PARTS[name] ?? name} = ${value}`))) },
          { title: t("Target"), cell: (row) => row.target ?? t("All traffic") },
          { title: t("Of the attack"), cell: (row) => percent(row.coverage) },
          { title: t("Of normal traffic"), cell: (row) => (row.certain ? percent(row.normal_rate) : t("Unknown")) },
          { title: t("Hits"), cell: (row) => compact(row.hits) },
          { title: t("Ends"), cell: (row) => dateTime(row.expires) },
          {
            title: "",
            cell: (row) => el(
              "div.row-actions",
              row.action === "drop"
                ? button(t("Only observe"), change(api.observePacketSignature, row.id), { name: "bx-show" })
                : button(t("Drop"), change(api.dropPacketSignature, row.id), { kind: "primary", name: "bx-shield" }),
              button(t("Remove"), change(api.removePacketSignature, row.id), { name: "bx-x" }),
            ),
          },
        ],
        rows,
        { rowKey: (row) => row.id },
      ),
  );
}

function observeForm(view, save) {
  const counts = Object.fromEntries((view.status?.observed ?? []).map((entry) => [entry.preset, entry.packets]));
  return el(
    "div.toggle-list",
    view.observable_presets.map((preset) => toggle(
      view.observe.includes(preset),
      async (on) => {
        const observe = on ? [...view.observe, preset] : view.observe.filter((name) => name !== preset);
        try {
          await save({ observe }, on ? t("{label} only observes", { label: dropName(preset) }) : t("{label} drops again", { label: dropName(preset) }));
        } catch (err) {
          failure(err);
        }
      },
      dropName(preset),
      counts[preset] ? t("{packets} packets would have been dropped", { packets: compact(counts[preset]) }) : null,
    )),
  );
}

/** Protected targets, service filters, TCP state, signatures and observe mode. */
export function shieldSections() {
  const state = el("div");
  const bodies = { targets: el("div"), services: el("div"), tcp: el("div"), signatures: el("div"), observe: el("div") };
  let view = null;

  const refresh = async () => update(await api.shield(), true);

  async function save(change, message) {
    update(await api.updateShield(change), true);
    toast(message);
  }

  function update(next, redraw = false) {
    const first = view === null;
    view = next;
    state.replaceChildren(
      view.status ? "" : notice("warn", t("Not in effect on this node"), t("This node has no XDP, or its ditchddos-l3 predates protected targets. Settings are still kept and sent to the other nodes.")),
    );
    bodies.targets.replaceChildren(
      el("div.table-tools", el("div.table-tools-end", button(t("Add a target"), () => targetDialog(view, undefined, save), { kind: "primary", name: "bx-plus" }))),
      targetsTable(view, save),
    );
    // A refresh must not take away what is being typed.
    if (first || redraw) {
      bodies.services.replaceChildren(servicesForm(view, save));
      bodies.tcp.replaceChildren(tcpStateForm(view, save));
      bodies.signatures.replaceChildren(signaturesForm(view, save, refresh));
      bodies.observe.replaceChildren(observeForm(view, save));
    }
  }

  return {
    nodes: [
      state,
      section(t("Protected targets"), t("Own limits, presets and source lists for an address, a network or a port, on this host or forwarded onward."), bodies.targets),
      section(t("Service presets"), t("Drops packets the service would never accept and limits its queries. Shapes and rates come from published filters and protocol documents."), bodies.services),
      section(t("TCP state"), t("Drops ACK, RST and FIN floods: segments of connections nobody opened, to this host or through it."), bodies.tcp),
      section(t("Packet signatures"), t("Finds what the packets of a flood have in common when its sources stay under every limit."), bodies.signatures),
      section(t("Only observe"), t("These presets count what they would drop and let it pass, to try a setting before it blocks anyone."), bodies.observe),
    ],
    load: async () => update(await api.shield()),
  };
}
