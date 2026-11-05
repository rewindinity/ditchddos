import { api } from "../api.js";
import { el } from "../dom.js";
import { ago, dateTime } from "../format.js";
import { button, empty, header, notice, section, select, statusDot, table, toast, toggle } from "../ui.js";

const DAY = 86_400;
const SOURCES = { acme: "Let's Encrypt", custom: "Custom" };
const PANEL_MODES = { plaintext: "No TLS (loopback)", self_signed: "Self-signed", acme: "Let's Encrypt", custom: "Custom" };

function expiry(held) {
  if (!held) return statusDot("idle", "Not held on this node");
  const days = Math.floor((held.expires_at - Date.now() / 1000) / DAY);
  const kind = days < 0 ? "bad" : days < 7 ? "warn" : "good";
  const left = days < 0 ? `expired ${-days} days ago` : `${days} days left`;
  return el("div", statusDot(kind, left), el("div.hint", dateTime(held.expires_at)));
}

function renewal(status) {
  if (!status) return "";
  const parts = [];
  if (status.last_attempt) parts.push(`tried ${ago(status.last_attempt)}`);
  if (status.next_attempt) parts.push(`next ${dateTime(status.next_attempt)}`);
  return el(
    "div",
    status.last_error ? statusDot("bad", status.last_error) : parts.length > 0 ? statusDot("good", "Renewing as planned") : "",
    parts.length > 0 && el("div.hint", parts.join(", ")),
    status.consecutive_failures > 1 && el("div.hint", `${status.consecutive_failures} failures in a row`),
  );
}

// "", true or false: the domain's own setting, with "" following the shared one.
function autoRenewControl(row, shared, reload) {
  return select(row.auto_renew === null || row.auto_renew === undefined ? "" : String(row.auto_renew), [
    ["", `As set for all (${shared ? "on" : "off"})`],
    ["true", "On"],
    ["false", "Off"],
  ], async (value) => {
    try {
      await api.updateTlsPolicy(row.domain, {
        auto_renew: value === "" ? null : value === "true",
        renew_before_days: row.renew_before_days ?? null,
      });
      toast(`Auto-renew of ${row.domain} saved`);
      await reload();
    } catch (err) {
      toast(err.message, "bad");
    }
  }, { "aria-label": `Auto-renew ${row.domain}` });
}

function domainsTable(data, reload) {
  if (data.domains.length === 0) return empty("No domains yet");
  return table(
    [
      { title: "Domain", cell: (row) => el("strong", row.domain) },
      { title: "Source", cell: (row) => SOURCES[row.source] ?? row.source },
      { title: "Issuer", cell: (row) => (row.held?.self_signed ? "Self-signed" : row.held?.issuer ?? "") },
      { title: "Expires", cell: (row) => expiry(row.held) },
      { title: "Renewal", cell: (row) => renewal(row.renewal) },
      {
        title: "Auto-renew",
        cell: (row) => (row.source === "acme" ? autoRenewControl(row, data.acme.auto_renew, reload) : el("span.hint", "Not renewed here")),
      },
      {
        title: "Send to workers",
        cell: (row) =>
          row.source !== "custom"
            ? el("span.hint", "Each worker orders its own")
            : !row.syncable
              ? el("span.hint", "Upload it here to send it")
              : toggle(row.sync_to_workers, async (on) => {
                  try {
                    await api.updateTlsPolicy(row.domain, { sync_to_workers: on });
                    toast(on ? `${row.domain} goes to workers over TLS` : `${row.domain} stays on this node`);
                  } catch (err) {
                    toast(err.message, "bad");
                  }
                  await reload();
                }, `Send ${row.domain} to workers`, "Only to workers reached over https, since it holds the private key.", { hideLabel: true }),
      },
      {
        title: "",
        cell: (row) =>
          row.source === "acme"
            ? button("Renew now", async () => {
                const nodes = await api.renewCertificate(row.domain);
                const failed = nodes.filter((node) => node.error);
                if (failed.length > 0) toast(`Not renewed on ${failed.map((node) => `${node.node}: ${node.error}`).join("; ")}`, "bad");
                else toast(`Renewed ${row.domain}`);
                await reload();
              }, { name: "bx-refresh" })
            : "",
      },
    ],
    data.domains,
    { rowKey: (row) => row.domain },
  );
}

function workersTable(data) {
  const rows = data.workers.flatMap((worker) =>
    worker.error
      ? [{ node: worker.node, error: worker.error }]
      : (worker.certificates ?? []).map((status) => ({ node: worker.node, status })),
  );
  if (rows.length === 0) return empty("No worker reports certificates");
  return table(
    [
      { title: "Worker", mono: true, cell: (row) => row.node },
      { title: "Domain", cell: (row) => row.status?.domain ?? "" },
      {
        title: "Expires",
        cell: (row) => (row.error ? statusDot("bad", row.error) : row.status.expires_at ? expiry({ expires_at: row.status.expires_at }) : statusDot("warn", "None yet")),
      },
      { title: "Renewal", cell: (row) => renewal(row.status) },
    ],
    rows,
  );
}

export async function render(root) {
  const body = el("div");
  async function reload() {
    let data;
    try {
      data = await api.tls();
    } catch (err) {
      body.replaceChildren(notice("bad", "Certificates could not be loaded", err.message));
      return;
    }
    const panel = data.panel;
    body.replaceChildren(
      !data.local_node
        ? notice("info", "This panel serves no domains itself", "Issuers and expiry come from the nodes that hold the certificates, listed below.")
        : "",
      section("Domains", "Certificates this node serves. Workers order their own ACME certificates.", domainsTable(data, reload)),
      section(
        "Panel",
        "The certificate of this panel's own address.",
        el(
          "dl.account-facts",
          el("dt", "TLS"), el("dd", PANEL_MODES[panel.mode] ?? panel.mode),
          panel.domain && [el("dt", "Domain"), el("dd", panel.domain)],
          panel.held && [el("dt", "Issuer"), el("dd", panel.held.self_signed ? "Self-signed" : panel.held.issuer)],
          panel.held && [el("dt", "Expires"), el("dd", expiry(panel.held))],
          panel.renewal && [el("dt", "Renewal"), el("dd", renewal(panel.renewal))],
        ),
      ),
      section("Workers", "What each worker reports for its ACME certificates.", workersTable(data)),
    );
  }
  root.append(header("Certificates", "Every certificate in the cluster, and when it is renewed."), body);
  await reload();
  return null;
}
