import { api } from "../api.js";
import { el } from "../dom.js";
import { compact, duration } from "../format.js";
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
  panel,
  pill,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { t } from "../i18n.js";

const MODES = [
  ["no_block", t("Off")],
  ["deny_selected", t("Block selected ports")],
  ["allow_selected", t("Allow only selected ports")],
];

const MODE_HINTS = {
  no_block: t("Nothing is filtered. Rules are kept and apply once a mode is chosen."),
  deny_selected: t("Every port stays open except what a Drop rule closes."),
  allow_selected: t("Only ports a Pass rule opens accept connections. This node's own ports and the SSH port stay open automatically."),
};

const PROTOS = [
  ["tcp", "TCP"],
  ["udp", "UDP"],
  ["tcp_udp", "TCP + UDP"],
];

const ACTIONS = [
  ["pass", t("Pass")],
  ["drop", t("Drop")],
];

const ICMP = [
  ["allow", t("Allow")],
  ["limit", t("Limit (per source and in total)")],
  ["deny", t("Drop echo requests")],
];

const SERVICE_NAMES = {
  wireguard: "WireGuard",
  dns: "DNS",
  dns_resolver: t("DNS resolver"),
  ftp: "FTP",
  ssh: "SSH",
};

const REASON_NAMES = {
  shape: t("Malformed"),
  rate: t("Over the rate"),
  source: t("Unknown source"),
  reflection: t("Reflected responses"),
};

function stateDot(status, pending) {
  if (!status) return statusDot("idle", t("No firewall maps on this node"));
  if (!status.available) return statusDot("warn", t("The attached ditchddos-l3 predates the firewall"));
  if (status.state === "pending") return statusDot("warn", t("Pending: no SSH port configured"));
  if (status.state === "enforced") {
    return pending ? statusDot("warn", t("Enforced, waiting for a confirmation")) : statusDot("good", t("Enforced"));
  }
  return statusDot("idle", t("Blocks nothing"));
}

const actionOf = (rule, mode) => rule.action ?? (mode === "deny_selected" ? "drop" : "pass");
const PORTS = /^\s*\d{1,5}\s*(-\s*\d{1,5}\s*)?$/;

// The fields of one rule, filled from and written to `rule`.
function ruleFields(rule) {
  const sourcesHint = el("p.hint");
  const describe = () => {
    sourcesHint.textContent = rule.action === "drop"
      ? t("Optional blocklist: only these addresses are dropped, one per line. Empty drops everyone.")
      : t("Optional allowlist: only these addresses pass, one per line. Empty lets everyone through.");
  };
  describe();
  const sources = linesInput(rule.sources ?? [], (values) => { rule.sources = values; }, {
    class: "input mono",
    rows: 3,
    placeholder: "203.0.113.7\n10.8.0.0/24\n2001:db8::/48",
  });
  const ports = input(String(rule.ports ?? ""), (value) => {
    rule.ports = /^\d+$/.test(value.trim()) ? Number(value) : value.trim();
  }, { class: "input mono", placeholder: t("443 or 1000-2000"), required: true, pattern: PORTS.source });
  return el(
    "div.rule-form",
    el(
      "div.rule-form-row",
      field(t("Action"), segmented(rule.action, ACTIONS, (value) => {
        rule.action = value;
        describe();
      }, t("Action"))),
      field(t("Protocol"), segmented(rule.proto, PROTOS, (value) => { rule.proto = value; }, t("Protocol"))),
      field(t("Port or range"), ports),
    ),
    el("div.field", el("label", t("Source addresses")), sources, sourcesHint),
    field(t("Description"), input(rule.comment ?? "", (value) => { rule.comment = value; }, {
      placeholder: t("Optional, for example: MySQL for the office VPN"),
      maxlength: 200,
    })),
  );
}

function checkRule(rule) {
  if (!PORTS.test(String(rule.ports))) throw new Error(t("Enter a port from 1 to 65535 or a range such as 1000-2000."));
}

function cleanRule(rule) {
  const out = { proto: rule.proto, ports: rule.ports, action: rule.action };
  if (rule.sources?.length) out.sources = rule.sources;
  if (rule.comment?.trim()) out.comment = rule.comment.trim();
  if (rule.enabled === false) out.enabled = false;
  return out;
}

export function hostFirewallSection() {
  const settingsBody = el("div.stack");
  const rulesBody = el("div");
  const banner = el("div");
  let timer = null;
  let view = null;

  function drawBanner() {
    clearInterval(timer);
    const pending = view?.pending;
    if (!pending) {
      banner.replaceChildren();
      return;
    }
    const text = el("span");
    const tick = () => {
      const left = Math.max(0, pending.deadline - Math.floor(Date.now() / 1000));
      text.textContent = t("Confirm within {time}, or the previous rules come back.", { time: duration(left) });
    };
    tick();
    timer = setInterval(tick, 1000);
    banner.replaceChildren(
      notice(
        "warn",
        t("A stricter firewall is on trial"),
        text,
        button(t("Keep these rules"), async () => {
          update(await api.confirmFirewall(), true);
          toast(t("Confirmed the firewall"));
        }, { kind: "primary", name: "bx-check" }),
      ),
    );
  }

  const saved = () => structuredClone(view?.firewall ?? view?.defaults ?? { mode: "no_block", rules: [], admin_networks: [], icmp: "allow", confirm_secs: 120, flow_ttl_secs: 300 });

  async function save(next, done = t("Saved the firewall"), redrawSettings = true) {
    const send = (confirmNoListener) => api.updateFirewall(next, confirmNoListener);
    try {
      update(await send(false), redrawSettings);
    } catch (err) {
      if (err.status !== 409 || !String(err.message).includes("listens")) throw err;
      const sure = await confirmDialog({
        title: t("Nothing listens on port {port}", { port: next.ssh_port }),
        body: t("If this is not the port your SSH server uses, an enforced firewall can lock you out of this host. Save it anyway?"),
        action: t("Save anyway"),
      });
      if (!sure) return false;
      update(await send(true), redrawSettings);
    }
    toast(done);
    return true;
  }

  // Applies one change to the saved rules and saves them, so the table always shows what is in force.
  async function changeRules(change, done) {
    const next = saved();
    next.rules ??= [];
    change(next.rules, next.mode);
    next.rules = next.rules.map(cleanRule);
    await save(next, done, false);
  }

  function ruleDialog(index) {
    const mode = view?.firewall?.mode ?? "no_block";
    const existing = index === undefined ? null : view.firewall.rules[index];
    const rule = existing
      ? { ...structuredClone(existing), action: actionOf(existing, mode) }
      : { proto: "tcp", ports: "", sources: [], comment: "", action: mode === "deny_selected" ? "drop" : "pass" };
    formDialog({
      title: existing ? t("Edit rule") : t("Add a rule"),
      fields: ruleFields(rule),
      submit: existing ? t("Save rule") : t("Add rule"),
      onSubmit: async () => {
        checkRule(rule);
        await changeRules((rules) => {
          if (existing) rules[index] = rule;
          else rules.push(rule);
        }, existing ? t("Saved the rule") : t("Added the rule"));
      },
    });
  }

  function drawSettings() {
    const draft = saved();
    draft.admin_networks ??= [];
    const managed = { on: Boolean(view?.firewall) };
    const open = view?.always_open ?? { tcp: [], udp: [] };
    const modeHint = el("p.hint", MODE_HINTS[draft.mode]);
    const ssh = numberInput(draft.ssh_port ?? 0, (value) => { draft.ssh_port = value > 0 ? value : undefined; }, { min: 0, max: 65535, placeholder: "22" });
    const chips = (ports) => ports.length ? ports.map((port) => el("span.port-chip", String(port))) : el("span.hint", t("none"));
    settingsBody.replaceChildren(
      el("div.firewall-state", stateDot(view?.status, view?.pending)),
      field(t("Mode"), segmented(draft.mode, MODES, (value) => {
        draft.mode = value;
        modeHint.textContent = MODE_HINTS[value];
        if (value !== "no_block" && !draft.ssh_port) {
          draft.ssh_port = 22;
          ssh.value = "22";
        }
      }, t("Mode"))),
      modeHint,
      el(
        "div.field-grid",
        field(t("SSH port"), ssh, t("Always stays open. Until it is set, nothing is filtered.")),
        field(t("Ping (ICMP echo)"), select(draft.icmp, ICMP, (value) => { draft.icmp = value; })),
      ),
      el(
        "div.always-open",
        el("strong", t("Open automatically on this node")),
        el("div.always-open-row", el("span.always-open-label", "TCP"), chips([...new Set([...open.tcp, ...(draft.ssh_port ? [draft.ssh_port] : [])])].sort((a, b) => a - b))),
        el("div.always-open-row", el("span.always-open-label", "UDP"), chips(open.udp)),
        el("p.hint", t("DitchDDoS listeners, the panel, HTTP/3, the SSH port and declared services. No rule can close them.")),
      ),
      advanced(
        t("Advanced firewall settings"),
        field(t("Admin addresses"), linesInput(draft.admin_networks, (values) => { draft.admin_networks = values; }, { class: "input mono", rows: 3, placeholder: "203.0.113.7\n2001:db8::/48" }),
          t("Pass every rule in every mode, like the trusted networks and the panel's allowed networks.")),
        el(
          "div.field-grid",
          field(t("Confirmation time (seconds)"), numberInput(draft.confirm_secs, (value) => { draft.confirm_secs = value; }, { min: 1, max: 3600 }),
            t("A stricter change is undone unless you confirm it within this time.")),
        ),
        toggle(managed.on, (value) => { managed.on = value; }, t("Manage the firewall from the panel"),
          t("Off leaves the firewall to ditchddos-xdp firewall on each host.")),
      ),
      el("div.form-actions", button(t("Save firewall settings"), () => save(managed.on ? draft : null), { kind: "primary", name: "bx-save" })),
    );
  }

  function drawRules() {
    const firewall = view?.firewall;
    const mode = firewall?.mode ?? "no_block";
    const rows = (firewall?.rules ?? []).map((rule, index) => ({ rule, index }));
    const actionPill = (rule) => actionOf(rule, mode) === "drop" ? pill("bad", t("Drop")) : pill("good", t("Pass"));
    rulesBody.replaceChildren(
      el(
        "div.table-tools",
        el("span.hint", mode === "no_block"
          ? t("The firewall is off: these rules are kept but nothing is filtered.")
          : t("A rule for listed addresses wins over one for everyone; at a tie, Drop wins.")),
        el("div.table-tools-end", button(t("Add a rule"), () => ruleDialog(), { kind: "primary", name: "bx-plus" })),
      ),
      rows.length === 0
        ? empty(t("No firewall rules yet"), mode === "allow_selected"
          ? t("Only this node's own ports and the SSH port are open. Add a Pass rule for every other service.")
          : t("Add a rule to block or allow a port, a range, or single addresses on it."))
        : table(
          [
            {
              title: t("On"),
              cell: ({ rule, index }) => toggle(rule.enabled !== false, (on) => {
                changeRules((rules) => { rules[index].enabled = on; }, on ? t("Rule switched on") : t("Rule switched off")).catch((err) => {
                  failure(err);
                  drawRules();
                });
              }, t("Rule switched on"), null, { hideLabel: true }),
            },
            { title: t("Action"), cell: ({ rule }) => actionPill(rule) },
            { title: t("Protocol"), cell: ({ rule }) => PROTOS.find(([value]) => value === rule.proto)?.[1] ?? rule.proto },
            { title: t("Ports"), mono: true, cell: ({ rule }) => String(rule.ports) },
            {
              title: t("Source addresses"),
              cell: ({ rule }) => rule.sources?.length
                ? el("span.mono.source-list", { title: rule.sources.join("\n") }, rule.sources.length > 2 ? `${rule.sources.slice(0, 2).join(", ")} +${rule.sources.length - 2}` : rule.sources.join(", "))
                : el("span.hint", t("Everyone")),
            },
            { title: t("Description"), cell: ({ rule }) => rule.comment || el("span.hint", "—") },
            {
              title: "",
              cell: ({ rule, index }) => el(
                "div.row-actions",
                button("", () => ruleDialog(index), { name: "bx-edit", title: t("Edit rule") }),
                button("", async () => {
                  const sure = await confirmDialog({
                    title: t("Delete this rule?"),
                    body: `${actionOf(rule, mode) === "drop" ? t("Drop") : t("Pass")} ${PROTOS.find(([value]) => value === rule.proto)?.[1] ?? rule.proto} ${rule.ports}${rule.comment ? ` · ${rule.comment}` : ""}`,
                    action: t("Delete"),
                  });
                  if (sure) await changeRules((rules) => { rules.splice(index, 1); }, t("Deleted the rule"));
                }, { name: "bx-trash", title: t("Delete rule") }),
              ),
            },
          ],
          rows,
          { rowKey: ({ index }) => String(index) },
        ),
    );
  }

  function update(next, forceRedraw = false) {
    const first = view === null;
    view = next;
    drawBanner();
    drawRules();
    if (first || forceRedraw) drawSettings();
  }

  return {
    node: el(
      "div.firewall-stack",
      banner,
      section(
        t("Firewall mode"),
        t("Allows or blocks inbound ports in XDP, before traffic reaches anything else. Replies to the host's own connections always pass, and a stricter change must be confirmed before it stays."),
        settingsBody,
      ),
      panel(t("Firewall rules"), null, rulesBody),
    ),
    update,
    stop: () => clearInterval(timer),
  };
}

function servicesTable(drops) {
  if (drops.length === 0) return empty(t("Nothing refused yet"));
  return table(
    [
      { title: t("Service"), cell: (row) => SERVICE_NAMES[row.service] ?? row.service },
      { title: t("Reason"), cell: (row) => REASON_NAMES[row.reason] ?? row.reason },
      { title: t("Packets"), cell: (row) => compact(row.packets) },
    ],
    drops,
    { rowKey: (row) => `${row.service} ${row.reason}` },
  );
}

const portList = (text) => text.split(",").map((part) => Number(part.trim())).filter((port) => port > 0 && port < 65536);

export function servicesSection() {
  const body = el("div");
  let view = null;

  function draw() {
    const draft = structuredClone(view?.protocols ?? view?.protocol_defaults ?? {});
    draft.wireguard ??= [];
    draft.dns ??= [];
    draft.ftp ??= [];
    const ssh = { on: Boolean(draft.ssh), value: draft.ssh ?? { port: 22, new_per_min: 12, burst: 20, ban_after: 5, ban_window_secs: 60, ban_secs: 3600 } };
    const wgPorts = { text: draft.wireguard.map((service) => service.port).join(", ") };
    const wgPeers = { list: draft.wireguard[0]?.peers ?? [] };
    const dns = { text: draft.dns.map((service) => service.port).join(", "), resolver: draft.dns[0]?.role === "resolver", clients: draft.dns[0]?.clients ?? [] };
    const ftp = { text: draft.ftp.map((service) => service.control_port).join(", "), passive: draft.ftp[0]?.passive_ports ? String(draft.ftp[0].passive_ports) : "" };

    body.replaceChildren(
      el("h3.subhead", "WireGuard"),
      el(
        "div.field-grid",
        field(t("UDP ports"), input(wgPorts.text, (value) => { wgPorts.text = value; }, { class: "input mono", placeholder: "51820" })),
        field(t("Handshakes per source (per second)"), numberInput(draft.wireguard_handshake_pps, (value) => { draft.wireguard_handshake_pps = value; })),
        field(t("Handshake burst"), numberInput(draft.wireguard_handshake_burst, (value) => { draft.wireguard_handshake_burst = value; })),
      ),
      field(t("Known peers"), linesInput(wgPeers.list, (values) => { wgPeers.list = values; }, { class: "input mono", rows: 2, placeholder: "198.51.100.0/24" }),
        t("Endpoint networks of the peers. Empty takes handshakes from anywhere.")),
      el("h3.subhead", "DNS"),
      el(
        "div.field-grid",
        field(t("Ports"), input(dns.text, (value) => { dns.text = value; }, { class: "input mono", placeholder: "53" })),
        field(t("Queries per source (per second)"), numberInput(draft.dns_query_pps, (value) => { draft.dns_query_pps = value; })),
        field(t("Query burst"), numberInput(draft.dns_query_burst, (value) => { draft.dns_query_burst = value; })),
      ),
      toggle(Boolean(draft.dns_drop_any), (value) => { draft.dns_drop_any = value; }, t("Drop ANY queries")),
      toggle(dns.resolver, (value) => { dns.resolver = value; }, t("Recursive resolver"), t("Answers only the clients below, so it is no open resolver.")),
      field(t("Resolver clients"), linesInput(dns.clients, (values) => { dns.clients = values; }, { class: "input mono", rows: 2, placeholder: "10.0.0.0/8" })),
      el("h3.subhead", "FTP"),
      el(
        "div.field-grid",
        field(t("Control ports"), input(ftp.text, (value) => { ftp.text = value; }, { class: "input mono", placeholder: "21" })),
        field(t("Passive ports"), input(ftp.passive, (value) => { ftp.passive = value; }, { class: "input mono", placeholder: "50000-50100" })),
      ),
      el("h3.subhead", t("SSH and SFTP")),
      toggle(ssh.on, (value) => { ssh.on = value; }, t("Meter new SSH connections per source"), t("Trusted networks are never metered. No payload is read.")),
      el(
        "div.field-grid",
        field(t("Port"), numberInput(ssh.value.port, (value) => { ssh.value.port = value; }, { min: 1, max: 65535 })),
        field(t("New connections per minute"), numberInput(ssh.value.new_per_min, (value) => { ssh.value.new_per_min = value; }, { min: 1 })),
        field(t("Burst"), numberInput(ssh.value.burst, (value) => { ssh.value.burst = value; }, { min: 1 })),
        field(t("Ban after this many excess connections"), numberInput(ssh.value.ban_after, (value) => { ssh.value.ban_after = value; })),
        field(t("Ban length (seconds)"), numberInput(ssh.value.ban_secs, (value) => { ssh.value.ban_secs = value; })),
      ),
      button(t("Save services"), async () => {
        draft.wireguard = portList(wgPorts.text).map((port) => ({ port, peers: wgPeers.list }));
        draft.dns = portList(dns.text).map((port) => ({
          port,
          role: dns.resolver ? "resolver" : "authoritative",
          clients: dns.clients,
        }));
        draft.ftp = portList(ftp.text).map((port) => ({
          control_port: port,
          ...(ftp.passive.trim() ? { passive_ports: ftp.passive.trim() } : {}),
        }));
        if (ssh.on) draft.ssh = ssh.value;
        else delete draft.ssh;
        const none = draft.wireguard.length + draft.dns.length + draft.ftp.length === 0 && !draft.ssh;
        update(await api.updateProtocols(none && !view?.protocols ? null : draft), true);
        toast(t("Saved services"));
      }, { kind: "primary", name: "bx-save" }),
      el("h3.subhead", t("Refused on this node")),
      servicesTable(view?.status?.protocol_drops ?? []),
    );
  }

  function update(next, forceRedraw = false) {
    const first = view === null;
    view = next;
    if (first || forceRedraw) draw();
  }

  return {
    node: section(
      t("Services"),
      t("Filters for WireGuard, DNS, FTP and SSH in XDP, on this host or forwarded onward. Each service opens its ports in the firewall."),
      body,
    ),
    update,
  };
}

const WHICH = [
  ["dropped", t("Dropped packets")],
  ["passed", t("Passed packets")],
  ["both", t("Dropped and passed")],
];

export function captureLink(file) {
  return el("a.mono", { href: `/api/xdp/captures/${encodeURIComponent(file.name)}`, download: file.name }, file.name);
}

/** Packet captures of this node, started here or by an attack. */
export function captureSection() {
  const body = el("div");
  let view = null;
  const draft = { seconds: 10, which: "dropped", preset: "", proto: "", port: 0, sample_one_in: 1, max_pps: 2000 };

  function draw() {
    if (!view?.available) {
      body.replaceChildren(empty(t("Captures are unavailable"), t("This node has no XDP, or its ditchddos-l3 predates packet captures.")));
      return;
    }
    const running = view.running;
    body.replaceChildren(
      running
        ? notice("info", t("A capture is running"), t("{name} until {time}.", { name: running.name, time: new Date(running.until_unix * 1000).toLocaleTimeString() }))
        : "",
      el(
        "div.field-grid",
        field(t("Seconds"), numberInput(draft.seconds, (value) => { draft.seconds = value; }, { min: 1, max: 600 })),
        field(t("Packets"), select(draft.which, WHICH, (value) => { draft.which = value; })),
        field(t("Drop counter"), select(draft.preset, [["", t("Any")], ...(view.presets ?? []).map((name) => [name, name])], (value) => { draft.preset = value; })),
        field(t("Protocol"), select(draft.proto, [["", t("Any")], ["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP"]], (value) => { draft.proto = value; })),
        field(t("Destination port"), numberInput(draft.port, (value) => { draft.port = value; }, { min: 0, max: 65535 })),
        field(t("One packet in"), numberInput(draft.sample_one_in, (value) => { draft.sample_one_in = value; }, { min: 1 })),
        field(t("At most packets per second"), numberInput(draft.max_pps, (value) => { draft.max_pps = value; }, { min: 1 })),
      ),
      button(t("Start capture"), async () => {
        update(await api.startCapture({
          seconds: draft.seconds,
          which: draft.which,
          preset: draft.preset || null,
          proto: draft.proto || null,
          port: draft.port || null,
          sample_one_in: draft.sample_one_in,
          max_pps: draft.max_pps,
        }));
        toast(t("Capture started"));
      }, { kind: "primary", name: "bx-play" }),
      (view.files ?? []).length === 0
        ? empty(t("No captures yet"), t("An attack this node detects captures its first 60 seconds by itself."))
        : table(
            [
              { title: t("File"), cell: (file) => captureLink(file) },
              { title: t("Reason"), cell: (file) => file.reason },
              { title: t("Size"), cell: (file) => compact(file.bytes) },
              {
                title: "",
                cell: (file) => button(t("Delete"), async () => {
                  update(await api.deleteCapture(file.name));
                }, { name: "bx-trash", kind: "danger" }),
              },
            ],
            view.files,
            { rowKey: (file) => file.name },
          ),
    );
  }

  function update(next) {
    view = next;
    draw();
  }

  return {
    node: section(
      t("Packet captures"),
      t("The first 128 bytes of each chosen packet, as pcapng for Wireshark, kept as long as the attack reports."),
      body,
    ),
    update,
    load: async () => update(await api.captures()),
  };
}
