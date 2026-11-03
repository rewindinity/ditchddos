import { api } from "../api.js";
import { el } from "../dom.js";
import { compact, count, duration } from "../format.js";
import {
  button,
  confirmDialog,
  empty,
  failure,
  header,
  input,
  notice,
  section,
  table,
  toast,
  toggle,
} from "../ui.js";

const REFRESH_MS = 15_000;

const PRESETS = [
  ["preset_ditchddos", "Bans from the WAF", "Addresses from Block and ban rules."],
  ["preset_ratelimit", "Bans from rate limits", "Addresses over a hard limit."],
  ["preset_geoblock", "Geoblocking", "Country sets marked for L3 under IP sets."],
  ["preset_malicious", "Malicious networks", "Lists marked for L3 under IP sets."],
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

export async function render(root) {
  let filter = "";
  let nodes = [];
  let timer = null;
  let stale = false;

  const state = el("div");
  const totals = el("div");
  const bans = el("div");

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

  function draw() {
    const failed = nodes.filter((node) => node.error);
    const rows = nodes.flatMap((node) =>
      (node.list?.bans ?? []).map((ban) => ({ ...ban, node: node.node })),
    );
    const total = nodes.reduce((sum, node) => sum + (node.list?.total ?? 0), 0);
    const enforced = nodes.some((node) => node.list?.enforced);
    const shown = rows.filter((row) => row.ip.includes(filter.trim()));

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
              { title: "Address", mono: true, cell: (row) => row.ip },
              { title: "Reason", cell: (row) => REASONS[row.preset] ?? row.preset },
              { title: "Time left", cell: (row) => duration(row.remaining_secs) },
              { title: "Dropped packets", cell: (row) => compact(row.dropped_packets) },
              { title: "Node", cell: (row) => row.node },
              {
                title: "",
                cell: (row) =>
                  button("Unban", async () => {
                    await api.unban(row.ip);
                    toast(`Unbanned ${row.ip}`);
                    await load();
                  }),
              },
            ],
            shown,
            { rowKey: (row) => row.ip },
          ),
    );
  }

  async function load() {
    clearTimeout(timer);
    try {
      nodes = await api.bans();
      if (!stale) draw();
    } catch (err) {
      if (!stale) state.replaceChildren(notice("bad", "Bans could not be loaded", err.message));
    } finally {
      if (!stale) timer = setTimeout(load, REFRESH_MS);
    }
  }

  root.append(
    header("L3/L4 firewall", "Packet filtering in the network driver, before traffic reaches the WAF."),
    state,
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
    root.append(presetsSection(settings.xdp));
  } catch (err) {
    root.append(notice("bad", "Presets could not be loaded", err.message));
  }

  root.append(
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
