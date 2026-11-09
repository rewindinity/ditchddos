import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { bytes, count } from "../format.js";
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

const bitRate = (value) =>
  `${bytes(value)}/s, ${(value * 8 / 1e6).toLocaleString("en-US", { maximumFractionDigits: 1 })} Mbit/s`;

const GROUPS = [
  ["Bandwidth per source", "Used while Bandwidth limit is on.", [
    ["rate_bytes", "Rate, bytes per second", bitRate],
    ["rate_burst", "Burst, bytes", bytes],
  ]],
  ["SYN packets per source", "Used while SYN floods is on. 0 turns the limit off.", [
    ["syn_pps", "Rate, per second"],
    ["syn_burst", "Burst"],
  ]],
  ["Pings per source", "Used while ICMP floods is on.", [
    ["icmp_pps", "Rate, per second"],
    ["icmp_burst", "Burst"],
  ]],
  ["Fragments per source", "Used while Fragment attacks is on.", [
    ["frag_pps", "Rate, per second"],
    ["frag_burst", "Burst"],
  ]],
  ["Source grouping", "Every address in one prefix shares its limits. Per-address IPv6 limits are free to sidestep.", [
    ["v4_prefix", "IPv4 prefix length"],
    ["v6_prefix", "IPv6 prefix length"],
  ]],
  ["IPv6 extension headers", "More headers than this in one packet is a protocol anomaly. 0 allows up to 4.", [
    ["v6_max_ext", "Most headers"],
  ]],
];
const NUMBERS = GROUPS.flatMap(([, , fields]) => fields);

export function parsePorts(text) {
  const words = text.split(/[\s,]+/).filter(Boolean);
  const ports = words.map(Number);
  const bad = words.find((word, index) => !Number.isInteger(ports[index]) || ports[index] < 0 || ports[index] > 65535);
  if (bad !== undefined) throw new Error(`${bad} is not a port number.`);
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
    ? field("Meter ICMP errors too", select(
        draft.icmp_errors === undefined ? "" : String(draft.icmp_errors),
        [["", `As for every node (${base?.icmp_errors ? "yes" : "no"})`], ["true", "Yes"], ["false", "No"]],
        (value) => {
          if (value === "") delete draft.icmp_errors;
          else draft.icmp_errors = value === "true";
        },
      ))
    : toggle(draft.icmp_errors, (on) => {
        draft.icmp_errors = on;
        touch();
      }, "Meter ICMP errors too", "Off meters echo requests only, so floods of errors pass unmetered.");

  const followsKernel = !optional && (draft.amp_ephemeral === null || draft.amp_ephemeral === undefined);
  const ephemeral = numberControl(draft, "amp_ephemeral", {
    optional,
    max: 65535,
    placeholder: optional ? String(base?.amp_ephemeral ?? "from the kernel") : "32768",
  }, touch);
  const ephemeralField = field("Lowest ephemeral port", ephemeral, "UDP from a reflector port is dropped unless it lands at or above this port. 0 drops on the source port alone.");
  ephemeralField.hidden = followsKernel;
  const follow = optional
    ? null
    : toggle(followsKernel, (on) => {
        draft.amp_ephemeral = on ? null : Number(ephemeral.value || 32768);
        ephemeral.value = draft.amp_ephemeral ?? "";
        ephemeralField.hidden = on;
        touch();
      }, "Follow the kernel's ephemeral port range", "Read from ip_local_port_range on every node.");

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
      el("h3", "ICMP and anti-amplification"),
      el("p.hint", "Reflector ports are used while Anti-amplification is on."),
      icmpErrors,
      follow,
      ephemeralField,
      field("Reflector ports", ports, "Separate ports with commas or spaces."),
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
    title: `Limits of ${node.node}`,
    intro: "Leave a field empty to use the value set for every node.",
    fields: limitFields(draft, () => {}, { optional: true, base }),
    submit: "Save for this node",
    onSubmit: async () => {
      const empty = Object.keys(draft).length === 0;
      await api.updateNodeLimits(node.node, empty ? null : draft);
      toast(empty ? `${node.node} uses the shared limits` : `Saved the limits of ${node.node}`);
      await reload();
    },
  });
}

function nodeRows(xdp, reload) {
  const rows = xdp.nodes.filter((node) => node.status?.loaded || node.error);
  if (rows.length === 0) return empty("No node runs XDP", "Limits apply to nodes that run with XDP.");

  return table(
    [
      { title: "Node", cell: (node) => el("strong", node.node) },
      {
        title: "Decided by",
        cell: (node) => {
          if (node.error) return statusDot("bad", node.error);
          const overrides = Object.keys(node.status.node_limits ?? {}).length;
          if (!node.status.limits_managed) return statusDot("idle", "ditchddos-xdp on the node");
          return overrides > 0
            ? statusDot("warn", `This panel, ${count(overrides)} overridden here`)
            : statusDot("good", "This panel");
        },
      },
      {
        title: "In the map now",
        cell: (node) => {
          const live = node.status?.limits;
          if (!live) return "";
          const wanted = node.status.limits_managed
            ? effective(xdp.limits ?? xdp.defaults, node.status.node_limits)
            : null;
          const differs = wanted
            ? NUMBERS.filter(([key]) => key in wanted && wanted[key] !== live[key]).map(([key]) => key)
            : [];
          const summary = `SYN ${count(live.syn_pps)}/s, ${bytes(live.rate_bytes)}/s, /${live.v4_prefix} and /${live.v6_prefix}, ${count(node.status.amp_ports?.length ?? 0)} reflector ports`;
          return el(
            "div",
            summary,
            differs.length > 0 && el("div.hint", `Not yet applied: ${differs.join(", ")}`),
          );
        },
      },
      {
        title: "",
        cell: (node) =>
          node.status
            ? button("Override", () => overrideDialog(node, xdp, reload), { name: "bx-slider-alt" })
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
      toast(draft ? "Saved the XDP limits" : "The nodes keep their own XDP limits");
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
    }, "Set the limits from this panel", "Off leaves each node with what ditchddos-xdp limit and amp set there.");

    body.replaceChildren(managed, fields, form.bar, el("h3", "Nodes"), nodes);
  }

  function update(next, { redraw = false } = {}) {
    const first = xdp === null;
    xdp = next;
    if (first || redraw) draw();
    nodes.replaceChildren(nodeRows(xdp, reload));
  }

  function fail(err) {
    body.replaceChildren(notice("bad", "XDP limits could not be loaded", err.message));
  }

  return {
    node: section("Limits", "Per-source rates, the prefix that groups sources, and the reflector ports. They change live, without reattaching.", body),
    update,
    fail,
  };
}
