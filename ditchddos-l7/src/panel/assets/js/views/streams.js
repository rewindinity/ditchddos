import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { bytes, count } from "../format.js";
import {
  advanced,
  button,
  confirmDialog,
  durationInput,
  empty,
  field,
  formDialog,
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
import { sourcesEditor } from "./xdpshield.js";
import { t } from "../i18n.js";

const REFRESH_MS = 10_000;
const PROXY_PROTOCOL = {
  tcp: [["off", t("Off")], ["v1", t("Version 1 (text)")], ["v2", t("Version 2 (binary)")]],
  udp: [["off", t("Off")], ["v2", t("Version 2, on every datagram")]],
};
const RESULTS = {
  banned: t("Banned"),
  source: t("Source not allowed"),
  limit: t("Too many at once"),
  rate: t("Too many a minute"),
  backend: t("Backend did not answer"),
};

const words = (text) => text.split(/[\s,]+/).map((part) => part.trim()).filter(Boolean);

function streamDialog(view, index, save) {
  const stream = structuredClone(view.streams[index] ?? { ...view.defaults, bind: "0.0.0.0:", backends: [] });
  const idle = input(stream.idle_timeout_secs ?? "", (value) => {
    if (value.trim() === "") delete stream.idle_timeout_secs;
    else stream.idle_timeout_secs = Number(value);
  }, { type: "number", min: 1 });
  const proxy = el("div");
  const drawProtocol = () => {
    const choices = PROXY_PROTOCOL[stream.protocol];
    if (!choices.some(([value]) => value === stream.proxy_protocol)) stream.proxy_protocol = "off";
    idle.placeholder = String(view.idle_timeout_secs[stream.protocol]);
    clear(proxy).append(field(
      t("PROXY protocol to the backend"),
      select(stream.proxy_protocol, choices, (value) => { stream.proxy_protocol = value; }),
      t("Tells the backend the client's address. The backend must expect it, or it cannot read the connection."),
    ));
  };
  drawProtocol();
  formDialog({
    title: index === undefined ? t("Add a stream") : t("Change {name}", { name: stream.name }),
    intro: t("Passes a port on to a server as it is, such as SSH, a database, mail or a game."),
    fields: [
      field(t("Name"), input(stream.name, (value) => { stream.name = value.trim(); }, { required: true, maxlength: 64, class: "input mono", placeholder: "ssh" })),
      field(t("Protocol"), segmented(stream.protocol, [["tcp", "TCP"], ["udp", "UDP"]], (value) => {
        stream.protocol = value;
        drawProtocol();
      }, t("Protocol"))),
      field(t("Listen on"), input(stream.bind, (value) => { stream.bind = value.trim(); }, { required: true, class: "input mono", placeholder: "0.0.0.0:2222" }), t("Address and port on this side. The network firewall opens it by itself.")),
      field(t("Backends"), linesInput(stream.backends, (values) => { stream.backends = values; }, { class: "input mono", rows: 3, placeholder: "10.0.0.5:22" }), t("One host:port per line, taken in turn. One that does not answer is passed over.")),
      proxy,
      el(
        "div.field-grid",
        field(t("Open at once, one client"), numberInput(stream.per_client, (value) => { stream.per_client = value; }, { min: 0 }), t("0 for no limit.")),
        field(t("New in a minute, one client"), numberInput(stream.new_per_minute, (value) => { stream.new_per_minute = value; }, { min: 0 }), t("0 for no limit.")),
        field(t("Open at once, everyone"), numberInput(stream.max_connections, (value) => { stream.max_connections = value; }, { min: 1 })),
        field(t("Close when idle (seconds)"), idle),
      ),
      advanced(
        t("Sources and nodes"),
        sourcesEditor(stream, "allow", t("Only these sources")),
        sourcesEditor(stream, "deny", t("Never these sources")),
        el(
          "div.field-grid",
          field(t("Nodes"), input((stream.nodes ?? []).join(", "), (value) => { stream.nodes = words(value); }, { class: "input mono", placeholder: view.node_id }), t("Node IDs that open this port. Empty means every node with a proxy.")),
          field(t("Wait for a backend"), durationInput(stream.connect_timeout_secs, (value) => { stream.connect_timeout_secs = value; }, { min: 1 })),
        ),
      ),
    ],
    submit: index === undefined ? t("Add a stream") : t("Save changes"),
    onSubmit: async () => {
      const streams = [...view.streams];
      if (index === undefined) streams.push(stream);
      else streams[index] = stream;
      await save(streams);
    },
  });
}

function state(stream, status) {
  if (!stream.enabled) return statusDot("idle", t("Off"));
  if (!status) return statusDot("idle", t("Runs on other nodes"));
  if (status.error) return statusDot("bad", status.error);
  return statusDot("good", t("Open"));
}

function refused(status) {
  const parts = Object.entries(RESULTS)
    .filter(([key]) => status?.results[key])
    .map(([key, label]) => `${label}: ${count(status.results[key])}`);
  return parts.length ? el("div.domain-cell", parts.map((part) => el("span", part))) : "—";
}

export async function render(root) {
  let view;
  const body = el("div");
  const save = async (streams) => {
    view = await api.updateStreams(streams);
    toast(t("Changes saved"));
    draw();
  };
  const add = button(t("Add a stream"), () => streamDialog(view, undefined, save), { kind: "primary", name: "bx-plus" });
  root.append(header(t("TCP and UDP streams"), t("Services other than websites behind the same bans, IP sets and limits."), add), body);
  try {
    view = await api.streams();
  } catch (err) {
    add.disabled = true;
    root.append(notice("bad", t("The streams could not be loaded"), err.message));
    return null;
  }

  function draw() {
    if (view.streams.length === 0) {
      clear(body).append(empty(t("No streams yet"), t("Add one to protect SSH, a database, mail or a game server.")));
      return;
    }
    const at = (stream) => view.streams.indexOf(stream);
    const without = (stream) => view.streams.filter((other) => other !== stream);
    const frame = table([
      {
        title: t("Name"),
        cell: (stream) => el("div.domain-cell", el("strong", stream.name), el("span.hint", `${stream.protocol.toUpperCase()} ${stream.bind}`)),
      },
      { title: t("Backends"), mono: true, cell: (stream) => el("div.domain-cell", stream.backends.map((backend) => el("span", backend))) },
      { title: t("State"), cell: (stream) => state(stream, view.status[stream.name]) },
      { title: t("Open now"), cell: (stream) => count(view.status[stream.name]?.open ?? 0) },
      { title: t("Accepted"), cell: (stream) => count(view.status[stream.name]?.results.accepted ?? 0) },
      { title: t("Refused"), cell: (stream) => refused(view.status[stream.name]) },
      {
        title: t("Traffic in / out"),
        cell: (stream) => {
          const status = view.status[stream.name];
          return status ? `${bytes(status.bytes_from_clients)} / ${bytes(status.bytes_to_clients)}` : "—";
        },
      },
      {
        title: "",
        cell: (stream) => el(
          "div.row-actions",
          toggle(stream.enabled, async (value) => {
            try {
              await save(view.streams.map((other) => (other === stream ? { ...stream, enabled: value } : other)));
            } catch (err) {
              toast(err.message, "bad");
              draw();
            }
          }, t("On"), null, { hideLabel: true }),
          button("", () => streamDialog(view, at(stream), save), { name: "bx-pencil", title: t("Change {name}", { name: stream.name }), kind: "quiet" }),
          button("", async () => {
            const sure = await confirmDialog({
              title: t("Remove {name}?", { name: stream.name }),
              body: t("Its port closes and open connections end."),
              action: t("Remove"),
            });
            if (sure) await save(without(stream));
          }, { name: "bx-trash", title: t("Remove {name}", { name: stream.name }), kind: "quiet" }),
        ),
      },
    ], view.streams, { rowKey: (stream) => stream.name });
    frame.classList.add("table-sticky");
    clear(body).append(section(
      t("Streams"),
      t("Counters are this node's ({node}), since it started. Changing a stream ends its open connections.", { node: view.node_id }),
      frame,
    ));
  }
  draw();
  const timer = setInterval(async () => {
    if (document.hidden || document.querySelector("dialog[open]")) return;
    try {
      view = await api.streams();
      draw();
    } catch {
      // The next turn tries again.
    }
  }, REFRESH_MS);
  return () => clearInterval(timer);
}
