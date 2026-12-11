import { api } from "../api.js";
import { clear, el } from "../dom.js";
import {
  button,
  confirmDialog,
  field,
  header,
  input,
  notice,
  numberInput,
  panel,
  select,
  table,
  toast,
  toggle,
} from "../ui.js";
import { t } from "../i18n.js";

const POLL_MS = 1000;

const CHECKS = () => [
  ["slowloris", t("Slowloris"), t("50 connections that send headers one line every 2 seconds")],
  ["slow_body", t("Slow body"), t("50 uploads that send one byte every 2 seconds")],
  ["h2_rapid_reset", t("HTTP/2 rapid reset"), t("Streams opened and reset at once, at most 500 a second")],
  ["bot", t("Scripted bot"), t("Up to 200 requests from a client that announces itself as a script")],
];

const OUTCOMES = () => ({
  acted: ["good", t("Stopped")],
  not_acted: ["bad", t("Not stopped")],
  skipped: ["warn", t("Skipped")],
});

function outcomeBadge(outcome) {
  const [kind, label] = OUTCOMES()[outcome] ?? ["warn", outcome];
  return el(`span.pill.pill-${kind}`, label);
}

function report(state) {
  const result = state.report;
  if (!result) return el("p.hint", t("No check has run on this node yet."));
  const checkName = Object.fromEntries(CHECKS().map(([id, label]) => [id, label]));
  return el(
    "div",
    result.l3.length
      ? panel(t("L3 self-test"), t("Crafted packets through the live XDP program. The verdict is that of the last packet of each case."), table([
        { title: t("Case"), cell: (row) => row.description },
        { title: t("Packets"), cell: (row) => String(row.packets) },
        { title: t("Verdict"), cell: (row) => el(`span.pill.pill-${row.verdict === "drop" ? "good" : row.verdict === "pass" ? "bad" : "warn"}`, row.verdict) },
        { title: t("Counter"), mono: true, cell: (row) => row.counter },
      ], result.l3))
      : null,
    result.l3_error ? notice("warn", t("The L3 self-test did not run"), result.l3_error) : null,
    result.l7.length
      ? panel(t("L7 checks"), result.target ? t("Aimed at {target} as {host}.", { target: result.target, host: result.domain ?? "" }) : null, table([
        { title: t("Check"), cell: (row) => checkName[row.check] ?? row.check },
        { title: t("Result"), cell: (row) => outcomeBadge(row.outcome) },
        { title: t("Details"), cell: (row) => row.detail },
        { title: t("Seconds"), cell: (row) => (row.millis / 1000).toFixed(1) },
      ], result.l7))
      : null,
    result.notes.map((note) => el("p.hint", note)),
    result.stopped ? notice("warn", t("Stopped before the end"), t("The check was aborted, or the node stopped answering its own probes.")) : null,
  );
}

export async function render(root) {
  let domains = [];
  let workers = [];
  try {
    const [list, settings] = await Promise.all([api.domains(), api.settings().catch(() => null)]);
    domains = list.map(({ domain }) => domain.domain);
    workers = settings?.cluster?.worker_nodes ?? [];
  } catch (err) {
    root.append(notice("bad", t("This page could not be loaded"), err.message));
    return null;
  }

  const choice = { l3: true, checks: new Set(["slowloris", "slow_body", "h2_rapid_reset", "bot"]), domain: domains[0] ?? "", from: "", target: "", http_port: 80, https_port: 443 };
  const results = el("div");
  const controls = el("div");
  let timer = null;
  let running = false;

  async function refresh() {
    let state;
    try {
      state = await api.simulation(choice.from || undefined);
    } catch (err) {
      clear(results).append(notice("bad", t("The state could not be loaded"), err.message));
      return;
    }
    running = state.running;
    clear(results).append(...[
      running ? notice("warn", t("A check is running"), t("Results appear as each part finishes.")) : null,
      !state.l3_available && !choice.from ? notice("warn", t("The L3 self-test is unavailable"), t("Attach the XDP object again with this version so that it pins its program.")) : null,
      report(state),
    ].filter(Boolean));
    drawControls();
    clearTimeout(timer);
    if (running) timer = setTimeout(refresh, POLL_MS);
  }

  function drawControls() {
    const remote = Boolean(choice.from);
    clear(controls).append(
      panel(
        t("What to run"),
        t("Each L7 check stops after 30 seconds, sends at most 500 requests a second and opens at most 200 connections. Counters, rate buckets and bans of the test addresses move as they would in an attack."),
        remote ? null : toggle(choice.l3, (value) => { choice.l3 = value; }, t("L3 self-test"), t("SYN, ACK, RST and XMAS floods, amplification, fragments, ICMP, closed ports and protocol filters, through BPF_PROG_TEST_RUN. Nothing is sent.")),
        CHECKS().map(([id, label, hint]) => toggle(choice.checks.has(id), (value) => {
          if (value) choice.checks.add(id);
          else choice.checks.delete(id);
        }, label, hint)),
        el(
          "div.field-grid",
          field(t("Domain"), select(choice.domain, domains.map((name) => [name, name]), (value) => { choice.domain = value; })),
          workers.length
            ? field(t("Run from"), select(choice.from, [["", t("This node, over loopback")], ...workers.map((url) => [url, url])], (value) => {
              choice.from = value;
              refresh();
            }))
            : null,
        ),
        remote
          ? el(
            "div.field-grid",
            field(t("Target address"), input(choice.target, (value) => { choice.target = value.trim(); }, { placeholder: "203.0.113.10" }), t("The public address of the node to check. The traffic crosses the network, so its XDP filter sees it.")),
            field(t("HTTP port"), numberInput(choice.http_port, (value) => { choice.http_port = value; }, { min: 1, max: 65535 })),
            field(t("HTTPS port"), numberInput(choice.https_port, (value) => { choice.https_port = value; }, { min: 1, max: 65535 })),
          )
          : null,
        el(
          "div.row-actions",
          running
            ? button(t("Abort"), async () => {
              await api.abortSimulation(choice.from || undefined);
              toast(t("Stopping the check"));
              refresh();
            }, { kind: "danger", name: "bx-stop" })
            : button(t("Start the check"), start, { kind: "primary", name: "bx-play" }),
        ),
      ),
    );
  }

  async function start() {
    const confirmed = await confirmDialog({
      title: t("Start a protection check?"),
      body: t("It attacks the chosen node for up to two minutes. Real visitors are not targeted, but the node does the work an attack would cost."),
      action: t("Start the check"),
    });
    if (!confirmed) return;
    const body = {
      l3: !choice.from && choice.l3,
      checks: [...choice.checks],
      domain: choice.domain || undefined,
    };
    if (choice.from) {
      Object.assign(body, { from: choice.from, target: choice.target, http_port: choice.http_port, https_port: choice.https_port });
    }
    try {
      await api.startSimulation(body);
    } catch (err) {
      toast(err.message);
      return;
    }
    refresh();
  }

  root.append(
    header(t("Check protection"), t("Runs short attacks on this node, or from one node on another, and shows which limit stopped each.")),
    controls,
    results,
  );
  drawControls();
  await refresh();
  return () => clearTimeout(timer);
}
