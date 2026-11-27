import { api } from "../api.js";
import { el } from "../dom.js";
import { compact, duration } from "../format.js";
import {
  button,
  confirmDialog,
  empty,
  field,
  input,
  linesInput,
  notice,
  numberInput,
  section,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { t } from "../i18n.js";

const MODES = [
  ["no_block", t("Block nothing")],
  ["allow_selected", t("Allow only the listed ports")],
  ["deny_selected", t("Block only the listed ports")],
];

const PROTOS = [
  ["tcp", "TCP"],
  ["udp", "UDP"],
  ["tcp_udp", "TCP + UDP"],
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

export function hostFirewallSection() {
  const body = el("div");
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

  function rulesTable(draft, redraw) {
    const rows = draft.rules.map((rule, index) => ({ rule, index }));
    return el(
      "div",
      rows.length === 0
        ? empty(t("No rules"), t("In allow mode only this node's own ports and the SSH port stay open."))
        : table(
            [
              {
                title: t("Protocol"),
                cell: ({ rule }) => select(rule.proto, PROTOS, (value) => { rule.proto = value; }),
              },
              {
                title: t("Ports"),
                cell: ({ rule }) => input(String(rule.ports), (value) => {
                  rule.ports = /^\d+$/.test(value.trim()) ? Number(value) : value.trim();
                }, { class: "input mono", placeholder: "443 or 1000-2000", "aria-label": t("Ports") }),
              },
              {
                title: t("Only from"),
                cell: ({ rule }) => input((rule.sources ?? []).join(", "), (value) => {
                  rule.sources = value.split(",").map((part) => part.trim()).filter(Boolean);
                }, { class: "input mono", placeholder: t("anyone"), "aria-label": t("Only from") }),
              },
              {
                title: t("Comment"),
                cell: ({ rule }) => input(rule.comment ?? "", (value) => { rule.comment = value; }, { "aria-label": t("Comment") }),
              },
              {
                title: "",
                cell: ({ index }) => button(t("Remove"), () => {
                  draft.rules.splice(index, 1);
                  redraw();
                }, { name: "bx-x" }),
              },
            ],
            rows,
            { rowKey: ({ index }) => String(index) },
          ),
      button(t("Add a rule"), () => {
        draft.rules.push({ proto: "tcp", ports: "", sources: [], comment: "" });
        redraw();
      }, { name: "bx-plus" }),
    );
  }

  async function save(draft, managed) {
    const firewall = managed ? draft : null;
    const send = (confirmNoListener) => api.updateFirewall(firewall, confirmNoListener);
    try {
      update(await send(false), true);
    } catch (err) {
      if (err.status !== 409 || !String(err.message).includes("listens")) throw err;
      const sure = await confirmDialog({
        title: t("Nothing listens on port {port}", { port: draft.ssh_port }),
        body: t("If this is not the port your SSH server uses, an enforced firewall can lock you out of this host. Save it anyway?"),
        action: t("Save anyway"),
      });
      if (!sure) return;
      update(await send(true), true);
    }
    toast(t("Saved the firewall"));
  }

  function draw() {
    const managed = { on: Boolean(view?.firewall) };
    const draft = structuredClone(view?.firewall ?? view?.defaults ?? { mode: "no_block", rules: [], admin_networks: [], icmp: "allow", confirm_secs: 120, flow_ttl_secs: 300 });
    draft.rules ??= [];
    draft.admin_networks ??= [];
    const rules = el("div");
    const redraw = () => rules.replaceChildren(rulesTable(draft, redraw));
    redraw();
    const open = view?.always_open ?? { tcp: [], udp: [] };
    body.replaceChildren(
      el("p", stateDot(view?.status, view?.pending)),
      toggle(managed.on, (value) => { managed.on = value; }, t("Manage the firewall from the panel"),
        t("Off leaves the firewall to ditchddos-xdp firewall on each host.")),
      el(
        "div.field-grid",
        field(t("Mode"), select(draft.mode, MODES, (value) => { draft.mode = value; })),
        field(t("SSH port"), numberInput(draft.ssh_port ?? 0, (value) => { draft.ssh_port = value > 0 ? value : undefined; }, { min: 0, max: 65535 }),
          t("Stays open in every mode. Until it is set, nothing is filtered.")),
        field(t("Ping (ICMP echo)"), select(draft.icmp, ICMP, (value) => { draft.icmp = value; })),
        field(t("Confirmation time (seconds)"), numberInput(draft.confirm_secs, (value) => { draft.confirm_secs = value; }, { min: 1, max: 3600 })),
      ),
      field(t("Admin addresses"), linesInput(draft.admin_networks, (values) => { draft.admin_networks = values; }, { class: "input mono", rows: 3, placeholder: "203.0.113.7\n2001:db8::/48" }),
        t("Pass every rule in every mode, like the trusted networks and the panel's allowed networks.")),
      el("h3.subhead", t("Rules")),
      rules,
      el("p.hint", t("Always open on this node: TCP {tcp}; UDP {udp}.", {
        tcp: open.tcp.join(", ") || t("none"),
        udp: open.udp.join(", ") || t("none"),
      })),
      button(t("Save the firewall"), () => save(draft, managed.on), { kind: "primary", name: "bx-save" }),
    );
  }

  function update(next, forceRedraw = false) {
    const first = view === null;
    view = next;
    drawBanner();
    if (first || forceRedraw) draw();
  }

  return {
    node: section(
      t("Host firewall"),
      t("Allows or blocks inbound ports in XDP, for hosts that run more than the web stack. Replies to the host's own connections pass, and a stricter change must be confirmed before it stays."),
      banner,
      body,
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
