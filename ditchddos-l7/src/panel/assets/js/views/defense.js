import { api } from "../api.js";
import { sparkline } from "../charts.js";
import { el } from "../dom.js";
import { count, dateTime, decimal, percent } from "../format.js";
import { later } from "../poll.js";
import {
  advanced, button, confirmDialog, empty, facts, field, formDialog, header, input, linesInput, notice, numberInput,
  paneTabs, panel, pill, section, segmented, select, table, textarea, toast, toggle,
} from "../ui.js";
import { t } from "../i18n.js";

const REFRESH_MS = 3000;
const MODES = [["off", t("Off")], ["observe", t("Observe")], ["enforce", t("Enforce")]];
const UPSTREAM_MODES = [["off", t("Off")], ["suggest", t("Suggest only")], ["enforce", t("Ask automatically")]];
const STEPS = {
  observe: t("Observe"),
  limit: t("Lower limits"),
  challenge: t("Challenge"),
  ban: t("Quicker bans"),
  upstream: t("Ask the provider"),
};
const REASONS = {
  attack_started: t("An attack started"),
  still_getting_through: t("It kept getting through"),
  link_saturated: t("The link was full"),
  calm: t("It has been calm"),
  settings_changed: t("The settings changed"),
};
const LINK_STATES = { ok: ["good", t("Room left")], alarm: ["warn", t("Filling up")], saturated: ["bad", t("Full")] };
const STATES = {
  suggested: ["warn", t("Waits for you")],
  starting: ["warn", t("Starting")],
  active: ["bad", t("Active")],
  stopping: ["warn", t("Stopping")],
  ended: ["good", t("Ended")],
  failed: ["bad", t("Failed")],
  rejected: ["good", t("Rejected")],
};
const CLASSES = {
  tcp_syn: "TCP SYN", tcp: "TCP", udp: "UDP", udp_reflected: t("reflected UDP"),
  icmp: "ICMP", fragment: t("fragments"), other: t("other"),
};
const MATCHES = [
  ["any", t("everything")], ["udp", "UDP"], ["udp_from", t("UDP from one port")], ["tcp_syn", "TCP SYN"],
  ["tcp", "TCP"], ["icmp", "ICMP"], ["fragment", t("fragments")],
];
const METHODS = { flowspec: "BGP FlowSpec", blackhole: "BGP blackhole (RTBH)", http: "HTTP API" };

const megabits = (bps) => `${bps >= 1e9 ? `${decimal(bps / 1e9)} Gbit/s` : `${decimal(bps / 1e6)} Mbit/s`}`;
const packets = (pps) => t("{n} packets/s", { n: count(pps) });
const shortNetwork = (network) => network.replace(/\/(32|128)$/, "");

function classes(load) {
  return load.classes.slice(0, 3).map(({ class: name, bps }) => {
    const port = name === "udp_reflected" && load.amp_port ? ` (${load.amp_port})` : "";
    return `${CLASSES[name] ?? name}${port} ${percent(bps, load.bps)}`;
  }).join(", ");
}

function links(report) {
  if (!report.links.length) return empty(t("No link is watched"), t("Turn the link monitor on in the settings."));
  return table([
    { title: t("Interface"), mono: true, cell: (link) => link.interface },
    { title: t("State"), cell: (link) => (link.percent === null ? pill("warn", t("Capacity unknown")) : pill(...LINK_STATES[link.state])) },
    { title: t("Incoming"), cell: (link) => `${megabits(link.rx_bps)}, ${packets(link.rx_pps)}` },
    { title: t("Outgoing"), cell: (link) => megabits(link.tx_bps) },
    { title: t("Of capacity"), cell: (link) => (link.percent === null ? "–" : `${link.percent}% / ${megabits(link.capacity_mbps * 1e6)}`) },
    { title: t("Lost by the network card"), cell: (link) => packets(link.rx_lost_pps) },
    { title: t("Last two minutes"), cell: (link) => sparkline(link.history, "var(--accent)", t("Incoming")) },
  ], report.links);
}

function targets(report) {
  if (!report.counts_destinations) {
    return el("p.hint", t("Needs XDP, and carpet bombing detection or requests to the provider turned on."));
  }
  const floods = report.floods.length
    ? table([
      { title: t("Network under attack"), mono: true, cell: (flood) => flood.network },
      { title: t("Addresses hit"), cell: (flood) => count(flood.addresses) },
      { title: t("Incoming"), cell: (flood) => `${megabits(flood.bps)}, ${packets(flood.pps)}` },
      { title: t("Kind of traffic"), cell: classes },
      { title: t("Since"), cell: (flood) => dateTime(flood.since) },
    ], report.floods)
    : "";
  const top = report.targets.length
    ? table([
      { title: t("Address"), mono: true, cell: (load) => shortNetwork(load.network) },
      { title: t("Incoming"), cell: (load) => `${megabits(load.bps)}, ${packets(load.pps)}` },
      { title: t("Kind of traffic"), cell: classes },
    ], report.targets)
    : el("p.hint", t("No traffic right now."));
  return [floods, top];
}

const scope = (domain, node) => domain ?? t("Node {node}", { node });

function ladder(node, report) {
  const now = report.steps.length
    ? table([
      { title: t("Where"), cell: (rung) => scope(rung.domain, node) },
      { title: t("Step"), cell: (rung) => pill(rung.step === "limit" ? "warn" : "bad", STEPS[rung.step] ?? rung.step) },
      { title: t("Why"), cell: (rung) => REASONS[rung.reason] ?? rung.reason },
      { title: t("Since"), cell: (rung) => dateTime(rung.since) },
    ], report.steps)
    : el("p.hint", t("No attack is being answered."));
  const history = report.changes.length
    ? el("details", el("summary", t("What happened before")), table([
      { title: t("Time"), cell: (change) => dateTime(change.at) },
      { title: t("Where"), cell: (change) => scope(change.domain, node) },
      { title: t("Step"), cell: (change) => `${STEPS[change.from]} → ${STEPS[change.to]}` },
      { title: t("Why"), cell: (change) => REASONS[change.reason] ?? change.reason },
      { title: t("In force"), cell: (change) => (change.enforced ? t("Yes") : t("Only observed")) },
    ], report.changes))
    : "";
  return [now, history];
}

function matchName(rule) {
  const { kind, port } = rule.matches;
  const name = kind === "udp_from" ? t("UDP from port {port}", { port }) : MATCHES.find(([key]) => key === kind)?.[1] ?? kind;
  return rule.rate_bytes ? t("{what} above {rate}", { what: name, rate: megabits(rule.rate_bytes * 8) }) : name;
}

function requests(url, report, reload) {
  const act = async (request, done) => {
    await api.actOnDefense({ node: url, request });
    toast(done);
    await reload();
  };
  const withdraw = async (entry) => {
    const sure = await confirmDialog({
      title: t("Withdraw this request?"),
      body: t("The provider lets the traffic to {target} through again.", { target: shortNetwork(entry.target) }),
      action: t("Withdraw"),
    });
    if (sure) await act({ action: "withdraw", id: entry.id }, t("Withdrawn"));
  };
  const actions = (entry) => {
    if (entry.state === "suggested") {
      return el(
        "div.row-actions",
        button(t("Approve"), () => act({ action: "approve", id: entry.id }, t("The provider is being asked")), { kind: "primary" }),
        button(t("Reject"), () => act({ action: "withdraw", id: entry.id }, t("Rejected"))),
      );
    }
    return entry.state === "active" || entry.state === "starting" ? button(t("Withdraw"), () => withdraw(entry)) : "";
  };
  // Routes are announced as soon as a peer that takes them connects.
  const unsent = (entry) => entry.state === "active" && entry.method !== "http"
    && !report.peers.some((peer) => peer.state === "established"
      && (entry.method !== "flowspec" || (entry.target.includes(":") ? peer.flowspec_v6 : peer.flowspec_v4)));
  return [
    report.peers.length
      ? table([
        { title: t("BGP peer"), mono: true, cell: (peer) => `${peer.address} AS${peer.remote_as}` },
        { title: t("Session"), cell: (peer) => (peer.state === "established" ? pill("good", t("Established")) : pill("bad", t("Not connected"))) },
        { title: "FlowSpec", cell: (peer) => [peer.flowspec_v4 && "IPv4", peer.flowspec_v6 && "IPv6"].filter(Boolean).join(", ") || t("No") },
        { title: t("Routes announced"), cell: (peer) => count(peer.announced) },
        { title: t("Last error"), cell: (peer) => peer.last_error ?? "" },
      ], report.peers)
      : "",
    report.mitigations.length
      ? table([
        { title: t("Target"), mono: true, cell: (entry) => shortNetwork(entry.target) },
        { title: t("State"), cell: (entry) => el("div", unsent(entry) ? pill("warn", t("Waiting for the BGP session")) : pill(...(STATES[entry.state] ?? ["warn", entry.state])), entry.error && el("p.hint", entry.error)) },
        { title: t("How"), cell: (entry) => [entry.via ?? METHODS[entry.method], entry.rule && matchName(entry.rule)].filter(Boolean).join(": ") },
        { title: t("Asked"), cell: (entry) => `${dateTime(entry.created_at)}, ${entry.by ?? t("automatically")}` },
        { title: t("Ends"), cell: (entry) => dateTime(entry.ended_at ?? entry.expires_at) },
        { title: "", cell: actions },
      ], report.mitigations, { rowKey: (entry) => entry.id })
      : el("p.hint", t("Nothing was asked of the provider.")),
  ];
}

function askDialog(url, settings, reload) {
  const upstream = settings.upstream;
  const request = { action: "start", method: upstream.bgp ? "blackhole" : "http", target: "", ttl_secs: upstream.ttl_secs, rate_mbps: 0, note: "" };
  let match = "any";
  let port = 53;
  const extra = el("div");
  const draw = () => {
    extra.replaceChildren(...{
      flowspec: () => [
        field(t("Traffic to filter"), select(match, MATCHES, (value) => { match = value; draw(); })),
        match === "udp_from" ? field(t("Source port"), numberInput(port, (value) => { port = value; }, { min: 1, max: 65535 })) : "",
        field(t("Still let through (Mbit/s)"), numberInput(request.rate_mbps, (value) => { request.rate_mbps = value; }, { min: 0 }), t("0 drops all of it.")),
      ],
      http: () => [field(t("Name in the settings"), url === null && upstream.http.length
        ? select(request.via ??= upstream.http[0].name, upstream.http.map(({ name }) => [name, name]), (value) => { request.via = value; })
        : input(request.via ?? "", (value) => { request.via = value; }))],
      blackhole: () => [notice("warn", t("The address goes offline"), t("A blackhole drops all traffic to the address, visitors included, so that the rest of the network stays up."))],
    }[request.method]().filter(Boolean));
  };
  draw();
  formDialog({
    title: t("Ask the provider"),
    intro: t("The request ends by itself after the time below."),
    fields: [
      field(t("Address or network"), input("", (value) => { request.target = value; }, { placeholder: "203.0.113.10" })),
      field(t("Method"), select(request.method, Object.entries(METHODS), (value) => { request.method = value; draw(); })),
      extra,
      field(t("Time (seconds)"), numberInput(request.ttl_secs, (value) => { request.ttl_secs = value; }, { min: 60 })),
      field(t("Note"), input("", (value) => { request.note = value; })),
    ],
    submit: t("Ask the provider"),
    onSubmit: async () => {
      const body = { ...request };
      if (body.method === "flowspec") body.matches = match === "udp_from" ? { kind: match, port } : { kind: match };
      else delete body.rate_mbps;
      if (body.method !== "http") delete body.via;
      await api.actOnDefense({ node: url, request: body });
      toast(t("The provider is being asked"));
      await reload();
    },
  });
}

function sharedBans(report) {
  const shared = report.shared_bans;
  return [
    facts([
      [t("Offered to other nodes"), count(shared.offered)],
      [t("Taken from other nodes"), count(shared.accepted)],
      [t("Refused: protected address"), count(shared.refused_protected)],
      [t("Refused: over the limit"), count(shared.refused_over_limit)],
    ]),
    shared.recent.length
      ? table([
        { title: t("Address"), mono: true, cell: (ban) => ban.ip },
        { title: t("Rule"), mono: true, cell: (ban) => ban.rule },
        { title: t("From"), cell: (ban) => ban.node },
        { title: t("Ends"), cell: (ban) => dateTime(ban.expires_at) },
      ], shared.recent)
      : "",
  ];
}

function nodeState({ node, url, report }, view, reload) {
  return el(
    "div",
    view.nodes.length > 1 ? el("h2", node) : "",
    panel(t("Network link"), t("How full the connection to the provider is. A full link can only be freed by the provider."), links(report)),
    panel(t("Where the traffic goes"), t("Counted by XDP before any filter."), targets(report)),
    panel(
      t("Escalation"),
      report.escalation === "enforce"
        ? t("Each step is harder than the one before and is taken only while the attack still gets through.")
        : t("Only observing: the steps are noted and change nothing."),
      ladder(node, report),
    ),
    report.upstream === "off"
      ? ""
      : panel(
        t("Requests to the provider"),
        report.upstream === "suggest" ? t("Automatic requests wait for your approval.") : t("Sent by the node itself and withdrawn after a time."),
        requests(url, report, reload),
        button(t("Ask the provider"), () => askDialog(url, view.settings, reload), { name: "bx-plus" }),
      ),
    report.shared_bans.mode === "off" ? "" : panel(t("Bans shared in the cluster"), null, sharedBans(report)),
  );
}

const HTTP_EXAMPLE = [{
  name: "provider",
  start: { method: "POST", url: "https://api.example.com/blackhole", headers: { Authorization: "Bearer KEY" }, body: "{\"ip\": \"{address}\"}" },
  stop: { method: "DELETE", url: "https://api.example.com/blackhole/{address}", headers: { Authorization: "Bearer KEY" } },
  single_address: true,
}];

const cloudflare = (name, start, stop) => {
  const call = (body) => ({
    method: "PATCH",
    url: "https://api.cloudflare.com/client/v4/zones/ZONE_ID/dns_records/RECORD_ID",
    headers: { Authorization: "Bearer API_TOKEN", "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { name, start: call(start), stop: call(stop), single_address: true };
};
const HTTP_TEMPLATES = [
  [t("Provider's API"), HTTP_EXAMPLE[0]],
  [t("Cloudflare: turn the proxy on"), cloudflare("cloudflare-proxy", { proxied: true }, { proxied: false })],
  [t("Cloudflare: point DNS elsewhere"), cloudflare("cloudflare-dns", { content: "203.0.113.20" }, { content: "203.0.113.10" })],
];

function bgpFields(upstream, redraw) {
  if (!upstream.bgp) {
    return button(t("Set up BGP"), () => {
      upstream.bgp = { local_as: 64512, router_id: "", peers: [{ address: "", remote_as: 0 }] };
      redraw();
    }, { name: "bx-plus" });
  }
  const { bgp } = upstream;
  const optional = (object, key) => (value) => {
    if (value.trim()) object[key] = value.trim();
    else delete object[key];
  };
  return el(
    "div",
    el(
      "div.field-grid",
      field(t("Own AS number"), numberInput(bgp.local_as, (value) => { bgp.local_as = value; }, { min: 1, max: 4294967295 })),
      field("Router ID", input(bgp.router_id, (value) => { bgp.router_id = value.trim(); }, { placeholder: "192.0.2.2" }), t("An IPv4 address of this server.")),
      field(t("Blackhole communities"), linesInput(bgp.blackhole_communities ?? ["65535:666"], (value) => { bgp.blackhole_communities = value; }), t("65535:666 is the standard one; many providers have their own.")),
    ),
    bgp.peers.map((peer, index) => el(
      "div.field-grid",
      field(t("Peer address"), input(peer.address, (value) => { peer.address = value.trim(); }, { placeholder: "192.0.2.1" })),
      field(t("Peer AS number"), numberInput(peer.remote_as, (value) => { peer.remote_as = value; }, { min: 1, max: 4294967295 })),
      field(t("Port"), numberInput(peer.port ?? 179, (value) => { peer.port = value; }, { min: 1, max: 65535 })),
      field(t("TCP MD5 password"), input(peer.password ?? "", optional(peer, "password"), { type: "password", autocomplete: "off" })),
      field(t("Connect from"), input(peer.source ?? "", optional(peer, "source")), t("Empty lets the system choose.")),
      button(t("Remove"), () => {
        bgp.peers.splice(index, 1);
        if (!bgp.peers.length) delete upstream.bgp;
        redraw();
      }),
    )),
    button(t("Add a peer"), () => {
      bgp.peers.push({ address: "", remote_as: 0 });
      redraw();
    }, { name: "bx-plus" }),
  );
}

function settingsForm(view, save) {
  const draft = structuredClone(view.settings);
  const { link, carpet, escalation, upstream, shared_bans: shared } = draft;
  const number = (object, key, label, hint, limits = { min: 0 }) =>
    field(label, numberInput(object[key], (value) => { object[key] = value; }, limits), hint);
  const optional = (key, label, placeholder, hint) => field(label, input(link[key] ?? "", (value) => {
    const parsed = Math.round(Number(value));
    if (value.trim() && parsed > 0) link[key] = parsed;
    else delete link[key];
  }, { type: "number", min: 1, placeholder }), hint);
  let httpText = upstream.http?.length ? JSON.stringify(upstream.http, null, 2) : "";
  const requests = textarea(httpText, (value) => { httpText = value; }, { rows: 14, spellcheck: "false", placeholder: JSON.stringify(HTTP_EXAMPLE, null, 2) });
  const bgp = el("div");
  const drawBgp = () => bgp.replaceChildren(bgpFields(upstream, drawBgp));
  drawBgp();
  const method = (key) => toggle(upstream.methods.includes(key), (on) => {
    upstream.methods = ["flowspec", "http", "blackhole"].filter((name) => (name === key ? on : upstream.methods.includes(name)));
  }, METHODS[key]);

  return el(
    "div",
    section(
      t("Escalation"),
      t("Answers an attack one step at a time: lower limits, challenges, quicker bans, then the provider. It steps back by itself once it is calm."),
      segmented(escalation.mode, MODES, (value) => { escalation.mode = value; }, t("Escalation")),
      notice("info", t("What enforcing changes"), t("Automatic Under Attack mode then waits for the challenge step instead of starting with the attack.")),
      field(t("Last step"), select(escalation.max_step, Object.entries(STEPS).slice(1), (value) => { escalation.max_step = value; })),
      advanced(t("Timing"), el(
        "div.field-grid",
        number(escalation, "step_up_after_secs", t("Next step after (seconds)"), t("Counted while the attack still gets through."), { min: 5, max: 3600 }),
        number(escalation, "step_down_after_secs", t("Step back after (seconds of calm)"), null, { min: 30, max: 86400 }),
      )),
    ),
    section(
      t("Carpet bombing"),
      t("Finds an attack spread over many addresses of a network, where each address gets too little to stand out. Costs XDP one more lookup per packet."),
      toggle(carpet.enabled, (value) => { carpet.enabled = value; }, t("Watch whole networks")),
      advanced(t("Thresholds"), el(
        "div.field-grid",
        number(carpet, "min_mbps", t("At least (Mbit/s)")),
        number(carpet, "min_pps", t("Or at least (packets/s)")),
        number(carpet, "baseline_multiplier", t("Times the usual traffic"), null, { min: 1 }),
        number(carpet, "min_addresses", t("Addresses hit, at least"), null, { min: 2 }),
        number(carpet, "v4_prefix", t("IPv4 network size (prefix)"), null, { min: 8, max: 31 }),
        number(carpet, "v6_prefix", t("IPv6 network size (prefix)"), null, { min: 16, max: 127 }),
      )),
    ),
    section(
      t("Bans shared in the cluster"),
      t("A client one node bans for an attack is banned on the others too. Bans from packet floods are never shared, as their source may be forged."),
      segmented(shared.mode, MODES, (value) => { shared.mode = value; }, t("Bans shared in the cluster")),
      toggle(shared.include_rate_limits, (value) => { shared.include_rate_limits = value; }, t("Share rate limit bans too")),
      el(
        "div.field-grid",
        number(shared, "max_per_minute", t("Taken per minute, at most"), t("Protects against a node that went wrong."), { min: 1 }),
        number(shared, "max_ban_secs", t("Longest shared ban (seconds)"), null, { min: 60 }),
      ),
    ),
    section(
      t("Network link"),
      t("Applies to this node only. Other nodes keep their own in config.json."),
      toggle(link.enabled, (value) => { link.enabled = value; }, t("Watch the network link")),
      el(
        "div.field-grid",
        optional("capacity_mbps", t("Capacity (Mbit/s)"), t("From the network card"), t("What you pay the provider for, if that is less than the network card can do.")),
        optional("capacity_pps", t("Capacity (packets/s)"), t("Not set")),
        number(link, "alarm_percent", t("Alarm at (%)"), null, { min: 1, max: 100 }),
        number(link, "saturated_percent", t("Full at (%)"), null, { min: 1, max: 100 }),
      ),
      advanced(t("Interfaces"), field(t("Interfaces"), linesInput(link.interfaces, (value) => { link.interfaces = value; }), t("One per line. Empty watches every network card."))),
    ),
    section(
      t("Requests to the provider"),
      t("When the link is full, asks the provider to drop the attack before it reaches this server. Applies to this node only."),
      segmented(upstream.mode, UPSTREAM_MODES, (value) => { upstream.mode = value; }, t("Requests to the provider")),
      el(
        "div.field-grid",
        field(t("Own networks"), linesInput(upstream.own_networks, (value) => { upstream.own_networks = value; }, { placeholder: "203.0.113.0/24" }), t("Nothing outside them is ever requested.")),
        field(t("Never touch"), linesInput(upstream.never, (value) => { upstream.never = value; }), t("Addresses that must stay reachable, such as DNS or management.")),
      ),
      el("div", el("h3", t("Methods, mildest first")), method("flowspec"), method("http"), method("blackhole")),
      el(
        "div.field-grid",
        number(upstream, "ttl_secs", t("Ends after (seconds)"), t("Twice as long each time the attack returns within a day."), { min: 60 }),
        number(upstream, "max_active", t("Requests at once, at most"), null, { min: 1 }),
        number(upstream, "flowspec_rate_mbps", t("FlowSpec: still let through (Mbit/s)"), t("For traffic that may be partly wanted, such as UDP."), { min: 0 }),
        number(upstream, "next_method_after_secs", t("Next method after (seconds)"), t("While the link stays full."), { min: 10 }),
      ),
      advanced("BGP", el("p.hint", t("Works with a provider's router, or with BIRD, GoBGP, ExaBGP or FRR on your network.")), bgp),
      advanced("HTTP API", el("div.row-actions", el("span.hint", t("Insert an example:")), HTTP_TEMPLATES.map(([label, example]) => button(label, () => {
        const list = httpText.trim() ? JSON.parse(httpText) : [];
        httpText = JSON.stringify([...list.filter((entry) => entry.name !== example.name), example], null, 2);
        requests.value = httpText;
      }))), field(
        t("Requests as JSON"),
        requests,
        t("For a provider's API, or one that moves DNS to a scrubbing service. {names} are filled in.", { names: "{address}, {network}, {id}, {captured}" }),
      )),
    ),
    el("div.row-actions", button(t("Save changes"), async () => {
      try {
        upstream.http = httpText.trim() ? JSON.parse(httpText) : [];
      } catch (err) {
        throw new Error(t("The HTTP API settings are not valid JSON: {error}", { error: err.message }));
      }
      await save(draft);
    }, { kind: "primary" })),
  );
}

export async function render(root, params = []) {
  let view;
  try {
    view = await api.defense();
  } catch (err) {
    root.append(notice("bad", t("This page could not be loaded"), err.message));
    return null;
  }
  const tabs = paneTabs([["now", t("Now")], ["settings", t("Settings")]], params[0]);
  const state = tabs.pane("now");
  const message = el("div");
  let cancel = () => {};
  let left = false;

  const draw = () => {
    const open = state.querySelector("details[open]") !== null;
    state.replaceChildren(...(view.nodes.length
      ? view.nodes.map((node) => nodeState(node, view, refresh))
      : [empty(t("No node reports yet"), t("Nodes running a release before 0.0.6 do not take part."))]));
    if (open) for (const details of state.querySelectorAll("details")) details.open = true;
  };
  const drawSettings = () => tabs.pane("settings").replaceChildren(settingsForm(view, async (settings) => {
    view = await api.saveDefense(settings);
    toast(t("Attack response saved"));
    draw();
    drawSettings();
  }));

  async function refresh() {
    cancel();
    try {
      view = await api.defense();
      message.replaceChildren();
      // A row being used must not change under the pointer or keyboard.
      if (!state.contains(document.activeElement) || document.activeElement === document.body) draw();
    } catch (err) {
      message.replaceChildren(notice("bad", t("The state could not be loaded"), err.message));
    }
    if (!left) cancel = later(refresh, REFRESH_MS);
  }

  root.append(
    header(t("Attack response"), t("What this server does when its own filters are not enough: a harder answer step by step, and help from the provider.")),
    message,
    ...tabs.nodes,
  );
  draw();
  drawSettings();
  cancel = later(refresh, REFRESH_MS);
  return () => {
    left = true;
    cancel();
  };
}
