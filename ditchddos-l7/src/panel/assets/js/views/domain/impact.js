import { ApiError, api } from "../../api.js";
import { el } from "../../dom.js";
import { ruleCell } from "../../explain.js";
import { ago } from "../../format.js";
import { t, tn } from "../../i18n.js";
import { button, confirmDialog, infoDialog, notice, pill, table } from "../../ui.js";

export const ANSWERS = {
  pass: ["good", t("Gets through")],
  challenge: ["warn", t("Gets a challenge")],
  block: ["bad", t("Blocked")],
};

// Saves the domain. When that breaks one of its saved rule tests, the server refuses, and the
// person decides.
export async function saveDomain(name, view) {
  try {
    return await api.updateDomain(name, view.domain, view.revision);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 412) throw err;
    const sure = await confirmDialog({
      title: t("Save although a rule test fails?"),
      body: err.message,
      action: t("Save anyway"),
      cancel: t("Go back"),
    });
    if (!sure) throw err;
    return api.updateDomain(name, view.domain, view.revision, true);
  }
}

export function caseTable(results, extra = []) {
  return table([
    { title: t("Rule test"), cell: (result) => result.name },
    { title: t("Expected"), cell: (result) => ANSWERS[result.expect][1] },
    {
      title: t("Result"),
      cell: (result) => (result.got
        ? pill(result.holds ? "good" : "bad", ANSWERS[result.got][1])
        : pill("bad", result.error ?? t("Unknown"))),
    },
    { title: t("Rule"), cell: (result) => (result.rule ? ruleCell(result.rule) : "") },
    ...extra,
  ], results);
}

function shiftSection(shift) {
  const [kind, to] = ANSWERS[shift.to];
  return el(
    "section.traffic-shift",
    el("div.row-actions", pill(...ANSWERS[shift.from]), el("span", { "aria-hidden": "true" }, "→"), pill(kind, to)),
    el("p", el("strong", tn(shift.requests, "About {n} request", "About {n} requests")), " · ",
      tn(shift.clients, "from at least {n} address", "from at least {n} addresses")),
    shift.signed_in
      ? notice(shift.to === "pass" ? "info" : "warn", tn(shift.signed_in, "About {n} of them from a signed-in visitor", "About {n} of them from signed-in visitors"))
      : "",
    shift.examples.length
      ? table([
        { title: t("Client"), cell: (row) => el("span.mono", row.client_ip) },
        { title: t("Request"), cell: (row) => el("span.mono", `${row.method} ${row.path}`) },
        { title: "User-Agent", cell: (row) => row.agent },
        { title: t("Rule"), cell: (row) => (row.rule ? ruleCell(row.rule) : "") },
      ], shift.examples)
      : "",
  );
}

function trafficPart(traffic) {
  if (!traffic.enabled) {
    return notice("info", t("Recent traffic is not kept"), t("Turn on the traffic sample to see what a change would do to the requests of the last day."), el("a.button", { href: "#/check" }, t("Open the rule test")));
  }
  if (!traffic.checked) return notice("info", t("No recent traffic yet"), t("The sample fills as requests arrive."));
  return el(
    "div",
    el("p.hint", t("Checked {checked} of about {requests} requests; the oldest came {since}.", { checked: traffic.checked, requests: traffic.requests, since: ago(traffic.since) })),
    traffic.shifts.length ? traffic.shifts.map(shiftSection) : notice("ok", t("Nothing changes for recent traffic")),
    el("p.hint", t("Not judged: request bodies, rate limits, bans and anything that depends on what a client did before.")),
  );
}

export function previewButton(name, view) {
  return button(t("Check on recent traffic"), async () => {
    const current = view();
    const result = await api.previewDomain(name, current.domain, current.revision);
    infoDialog(
      t("What this change would do"),
      ...(result.tests.length ? [caseTable(result.tests)] : []),
      trafficPart(result.traffic),
      ...result.nodes.map(({ node, error }) => notice("warn", t("{node} did not answer", { node }), error)),
    ).classList.add("dialog-wide");
  }, { name: "bx-test-tube" });
}
