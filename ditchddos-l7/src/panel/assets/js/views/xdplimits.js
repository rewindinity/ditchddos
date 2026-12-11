import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { bytes, count, decimal } from "../format.js";
import {
  button,
  editor,
  empty,
  field,
  formDialog,
  notice,
  section,
  select,
  statusDot,
  table,
  textarea,
  toast,
  toggle,
} from "../ui.js";
import { t, tn } from "../i18n.js";
import { nodeName } from "../nodes.js";

const bitRate = (value) =>
  `${bytes(value)}/s, ${decimal(value * 8 / 1e6)} Mbit/s`;

const GROUPS = [
  [t("Bandwidth per source"), t("Used while Bandwidth limit is on."), [
    ["rate_bytes", t("Rate, bytes per second"), bitRate],
    ["rate_burst", t("Burst, bytes"), bytes],
  ]],
  [t("Packets per source"), t("Every protocol. Used while Bandwidth limit is on. 0 turns the limit off."), [
    ["pps", t("Rate, per second")],
    ["pps_burst", t("Burst")],
  ]],
  [t("Automatic bans"), t("A source whose packets these limits keep dropping is banned under the ditchddos preset. 0 drops turns it off."), [
    ["auto_ban_after", t("Dropped packets")],
    ["auto_ban_window_secs", t("Within, seconds")],
    ["auto_ban_secs", t("Ban length, seconds")],
  ]],
  [t("SYN packets per source"), t("Used while SYN floods is on. 0 turns the limit off."), [
    ["syn_pps", t("Rate, per second")],
    ["syn_burst", t("Burst")],
  ]],
  [t("Pings per source"), t("Used while ICMP floods is on."), [
    ["icmp_pps", t("Rate, per second")],
    ["icmp_burst", t("Burst")],
    ["icmp_echo_total_pps", t("Echo requests from all sources, per second")],
  ]],
  [t("Fragments per source"), t("Used while Fragment attacks is on."), [
    ["frag_pps", t("Rate, per second")],
    ["frag_burst", t("Burst")],
  ]],
  [t("Source grouping"), t("Every address in one prefix shares its limits. Per-address IPv6 limits are free to sidestep."), [
    ["v4_prefix", t("IPv4 prefix length")],
    ["v6_prefix", t("IPv6 prefix length")],
  ]],
  [t("IPv6 extension headers"), t("More headers than this in one packet is a protocol anomaly. 0 allows up to 4."), [
    ["v6_max_ext", t("Most headers")],
  ]],
];
const NUMBERS = GROUPS.flatMap(([, , fields]) => fields);

export function parsePorts(text) {
  const words = text.split(/[\s,]+/).filter(Boolean);
  const ports = words.map(Number);
  const bad = words.find((word, index) => !Number.isInteger(ports[index]) || ports[index] < 0 || ports[index] > 65535);
  if (bad !== undefined) throw new Error(t("{bad} is not a port number.", { bad }));
  return [...new Set(ports)].sort((a, b) => a - b);
}

// What the configuration says for a node, in the same shape as the map values it reports.
function effective(limits, override) {
  const merged = { ...limits, ...(override ?? {}) };
  return { ...merged, icmp_errors: merged.icmp_errors ? 1 : 0 };
}

// In an override an empty field inherits, so it is removed from the draft rather than set to 0.
function numberControl(draft, key, { optional, placeholder, max }, onChange) {
  return el("input.input.input-number", {
    type: "number",
    min: 0,
    max,
    value: draft[key] ?? "",
    placeholder,
    oninput: (event) => {
      const raw = event.target.value;
      if (raw === "" && optional) delete draft[key];
      else draft[key] = Number(raw);
      onChange();
    },
  });
}

function limitFields(draft, touch, { optional = false, base = null } = {}) {
  const groups = GROUPS.map(([title, groupHint, fields]) =>
    el(
      "div.limit-group",
      el("h3", title),
      el("p.hint", groupHint),
      el(
        "div.field-grid",
        fields.map(([key, label, format]) => {
          const describe = () => (format && draft[key] > 0 ? format(draft[key]) : "");
          const note = el("p.hint", describe());
          const control = numberControl(draft, key, {
            optional,
            placeholder: base ? String(base[key]) : "",
          }, () => {
            note.textContent = describe();
            touch();
          });
          return el("div", field(label, control), note);
        }),
      ),
    ),
  );

  const icmpErrors = optional
    ? field(t("Meter ICMP errors too"), select(
        draft.icmp_errors === undefined ? "" : String(draft.icmp_errors),
        [["", base?.icmp_errors ? t("As for every node (yes)") : t("As for every node (no)")], ["true", t("Yes")], ["false", t("No")]],
        (value) => {
          if (value === "") delete draft.icmp_errors;
          else draft.icmp_errors = value === "true";
        },
      ))
    : toggle(draft.icmp_errors, (on) => {
        draft.icmp_errors = on;
        touch();
      }, t("Meter ICMP errors too"), t("Off meters echo requests only, so floods of errors pass unmetered."));

  const followsKernel = !optional && (draft.amp_ephemeral === null || draft.amp_ephemeral === undefined);
  const ephemeral = numberControl(draft, "amp_ephemeral", {
    optional,
    max: 65535,
    placeholder: optional ? String(base?.amp_ephemeral ?? t("from the kernel")) : "32768",
  }, touch);
  const ephemeralField = field(t("Lowest ephemeral port"), ephemeral, t("UDP from a reflector port is dropped unless it lands at or above this port. 0 drops on the source port alone."));
  ephemeralField.hidden = followsKernel;
  const follow = optional
    ? null
    : toggle(followsKernel, (on) => {
        draft.amp_ephemeral = on ? null : Number(ephemeral.value || 32768);
        ephemeral.value = draft.amp_ephemeral ?? "";
        ephemeralField.hidden = on;
        touch();
      }, t("Follow the kernel's ephemeral port range"), t("Read from ip_local_port_range on every node."));

  const portsError = el("p.form-error", { role: "alert", hidden: true });
  const ports = textarea((draft.amp_ports ?? []).join(", "), (text) => {
    try {
      if (optional && text.trim() === "") delete draft.amp_ports;
      else draft.amp_ports = parsePorts(text);
      portsError.hidden = true;
    } catch (err) {
      portsError.textContent = err.message;
      portsError.hidden = false;
    }
    touch();
  }, {
    class: "input mono",
    rows: 3,
    placeholder: base ? base.amp_ports.join(", ") : "53, 123, 1900",
  });

  return [
    ...groups,
    el(
      "div.limit-group",
      el("h3", t("ICMP and anti-amplification")),
      el("p.hint", t("Reflector ports are used while Anti-amplification is on.")),
      icmpErrors,
      follow,
      ephemeralField,
      field(t("Reflector ports"), ports, t("Separate ports with commas or spaces.")),
      portsError,
    ),
  ];
}

// Fields for an override of the shared limits, where an empty field keeps the shared value.
export function overrideFields(draft, base) {
  return limitFields(draft, () => {}, { optional: true, base });
}

function overrideDialog(node, xdp, reload) {
  const base = xdp.limits ?? xdp.defaults;
  const draft = structuredClone(node.status.node_limits ?? {});
  formDialog({
    title: t("Limits of {node}", { node: nodeName(node.node) }),
    intro: t("Leave a field empty to use the value set for every node."),
    fields: limitFields(draft, () => {}, { optional: true, base }),
    submit: t("Save for this node"),
    onSubmit: async () => {
      const empty = Object.keys(draft).length === 0;
      await api.updateNodeLimits(node.node, empty ? null : draft);
      toast(empty ? t("{node} uses the shared limits", { node: nodeName(node.node) }) : t("Saved the limits of {node}", { node: nodeName(node.node) }));
      await reload();
    },
  });
}

function nodeRows(xdp, reload) {
  const rows = xdp.nodes.filter((node) => node.status?.loaded || node.error);
  if (rows.length === 0) return empty(t("No node runs XDP"), t("Limits apply to nodes that run with XDP."));

  return table(
    [
      { title: t("Node"), cell: (node) => el("strong", nodeName(node.node)) },
      {
        title: t("Decided by"),
        cell: (node) => {
          if (node.error) return statusDot("bad", node.error);
          const overrides = Object.keys(node.status.node_limits ?? {}).length;
          if (!node.status.limits_managed) return statusDot("idle", t("ditchddos-xdp on the node"));
          return overrides > 0
            ? statusDot("warn", t("This panel, {overrides} overridden here", { overrides: count(overrides) }))
            : statusDot("good", t("This panel"));
        },
      },
      {
        title: t("In the map now"),
        cell: (node) => {
          const guard = node.status?.guard;
          const live = node.status?.limits && {
            ...node.status.limits,
            ...(guard && {
              pps: guard.pps,
              pps_burst: guard.pps_burst,
              auto_ban_after: guard.ban_after,
              auto_ban_window_secs: guard.ban_window_secs,
              auto_ban_secs: guard.ban_secs,
            }),
          };
          if (!live) return "";
          const wanted = node.status.limits_managed
            ? effective(xdp.limits ?? xdp.defaults, node.status.node_limits)
            : null;
          const differs = wanted
            ? NUMBERS.filter(([key]) => key in wanted && key in live && wanted[key] !== live[key]).map(([key]) => key)
            : [];
          const summary = tn(node.status.amp_ports?.length ?? 0, "SYN {syn_pps}/s, {rate_bytes}/s, /{v4_prefix} and /{v6_prefix}, {n} reflector port", "SYN {syn_pps}/s, {rate_bytes}/s, /{v4_prefix} and /{v6_prefix}, {n} reflector ports", { syn_pps: count(live.syn_pps), rate_bytes: bytes(live.rate_bytes), v4_prefix: live.v4_prefix, v6_prefix: live.v6_prefix });
          return el(
            "div",
            summary,
            differs.length > 0 && el("div.hint", t("Not yet applied: {fields}", { fields: differs.join(", ") })),
          );
        },
      },
      {
        title: "",
        cell: (node) =>
          node.status
            ? button(t("Override"), () => overrideDialog(node, xdp, reload), { name: "bx-slider-alt" })
            : "",
      },
    ],
    rows,
    { rowKey: (node) => node.node },
  );
}

// The editor keeps its draft across refreshes; only the node table follows the live state.
export function limitsSection() {
  const body = el("div.limit-body");
  const nodes = el("div");
  let xdp = null;

  async function reload() {
    update(await api.xdp(), { redraw: true });
  }

  function draw() {
    let draft = xdp.limits ? structuredClone(xdp.limits) : null;
    const form = editor(async () => {
      const saved = await api.updateLimits(draft);
      toast(draft ? t("Saved the XDP limits") : t("The nodes keep their own XDP limits"));
      update(saved, { redraw: true });
    });
    form.onDiscard(() => {
      form.clean();
      draw();
    });

    const fields = el("div.limit-fields", draft ? limitFields(draft, form.touch) : []);
    const live = xdp.nodes.find((node) => node.status?.limits)?.status;
    const managed = toggle(draft !== null, (on) => {
      if (on) {
        // Starting from what a node runs now changes nothing until a field is edited.
        draft = structuredClone(xdp.defaults);
        if (live) {
          for (const [key] of NUMBERS) draft[key] = live.limits[key];
          draft.icmp_errors = live.limits.icmp_errors !== 0;
          draft.amp_ports = live.amp_ports ?? draft.amp_ports;
        }
        fields.replaceChildren(...limitFields(draft, form.touch));
      } else {
        draft = null;
        clear(fields);
      }
      form.touch();
    }, t("Set the limits from this panel"), t("Off leaves each node with what ditchddos-xdp limit and amp set there."));

    body.replaceChildren(managed, fields, form.bar, el("h3", t("Nodes")), nodes);
  }

  function update(next, { redraw = false } = {}) {
    const first = xdp === null;
    xdp = next;
    if (first || redraw) draw();
    nodes.replaceChildren(nodeRows(xdp, reload));
  }

  function fail(err) {
    body.replaceChildren(notice("bad", t("XDP limits could not be loaded"), err.message));
  }

  return {
    node: section(t("Limits"), t("Per-source rates, the prefix that groups sources, and the reflector ports. They change live, without reattaching."), body),
    update,
    fail,
  };
}
