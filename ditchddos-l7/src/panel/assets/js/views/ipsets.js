import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { ago, count } from "../format.js";
import { PRESET_SWITCHES } from "../presets.js";
import {
  button,
  confirmDialog,
  empty,
  field,
  header,
  notice,
  section,
  select,
  table,
  toast,
  toggle,
} from "../ui.js";

const CATEGORIES = [
  ["geoip", "Countries", "Named after the country code, such as PL.cidr."],
  ["malicious", "Malicious networks", "Lists such as Spamhaus DROP or Tor exits."],
  ["uptime", "Uptime monitors", "Addresses of the monitors you use."],
  ["proxies", "Trusted proxies", "Load balancers and CDNs that listeners.trusted_proxies may name."],
  ["asn", "Networks by AS", "AS16509.cidr for one AS, group-hosting.cidr for a group. WAF rules name them AS16509 or group:hosting."],
];

function feedDetails(set) {
  const figures = set.feed_state;
  if (!figures) return null;
  const { bogons, protected: kept, too_broad: broad } = figures.removed;
  const parts = [`${count(figures.entries)} entries`];
  parts.push(bogons + kept + broad === 0
    ? "guards removed nothing"
    : `guards removed ${count(bogons)} non-global, ${count(kept)} protected, ${count(broad)} too broad`);
  if (figures.last_change) {
    const delta = figures.last_change_entries;
    parts.push(`${delta >= 0 ? "+" : "−"}${count(Math.abs(delta))} ${ago(figures.last_change)}`);
  }
  return el("div.hint", parts.join(" · "));
}

function setName(set) {
  if (!set.feed) return el("strong", set.name);
  return el(
    "div",
    el("strong", set.name),
    el("span.hint", set.feed === "countries" || set.feed === "asns" ? " from RIPEstat" : ` from feed ${set.feed}`),
    !set.in_l7 && el("span.hint", " · XDP only while XDP enforces it"),
    feedDetails(set),
  );
}

function uploadSection(refresh) {
  const draft = { category: "geoip", file: null, xdp: false };
  const picker = el("input", {
    type: "file",
    accept: ".cidr,.txt",
    onchange: (event) => {
      [draft.file] = event.target.files;
    },
  });
  const xdpToggle = el("div", toggle(false, (value) => { draft.xdp = value; }, "Also block at L3 with XDP"));

  return section(
    "Upload a list",
    "One IP, subnet or range (a.b.c.d-e.f.g.h) per line. Lines starting with # or ; are ignored. Uploading a name that exists replaces it.",
    el(
      "div.field-grid",
      field("File", picker),
      field("Kind of list", select("geoip", CATEGORIES.map(([value, label]) => [value, label]), (value) => {
        draft.category = value;
        const noXdp = value === "uptime" || value === "proxies";
        xdpToggle.hidden = noXdp;
        if (noXdp) draft.xdp = false;
      })),
    ),
    xdpToggle,
    button("Upload list", async () => {
      if (!draft.file) {
        toast("Choose a .cidr or .txt file first.", "bad");
        return;
      }
      const sets = await api.uploadIpSet(draft.category, draft.file.name, draft.file, draft.xdp);
      const uploaded = sets.find((set) => set.category === draft.category && set.file === draft.file.name);
      if (draft.xdp && uploaded?.preset_enabled === false) {
        const preset = PRESET_SWITCHES[draft.category][1];
        toast(`Uploaded ${draft.file.name}. It goes to XDP once ${preset} is on under L3/L4 firewall`, "warn");
      } else {
        toast(`Uploaded ${draft.file.name}`);
      }
      picker.value = "";
      draft.file = null;
      refresh(sets);
    }, { kind: "primary", name: "bx-upload" }),
  );
}

export async function render(root) {
  const lists = el("div");

  function draw(sets) {
    clear(lists);
    for (const [category, label, hint] of CATEGORIES) {
      const inCategory = sets.filter((set) => set.category === category);
      lists.append(
        section(
          label,
          hint,
          inCategory.length === 0
            ? empty(`No ${label.toLowerCase()} loaded`)
            : table(
                [
                  { title: "Set", cell: setName },
                  { title: "IPv4 subnets", cell: (set) => count(set.ipv4_prefixes) },
                  { title: "IPv6 subnets", cell: (set) => count(set.ipv6_prefixes) },
                  {
                    title: "Skipped lines",
                    cell: (set) => (set.invalid_lines > 0 ? count(set.invalid_lines) : "None"),
                  },
                  {
                    title: "Block at L3",
                    cell: (set) =>
                      set.xdp === null
                        ? "Not applicable"
                        : toggle(set.xdp, async (enabled) => {
                            try {
                              draw(await api.setIpSetXdp(set.category, set.file, enabled));
                              const preset = PRESET_SWITCHES[set.category]?.[1];
                              if (enabled && set.preset_enabled === false) {
                                toast(`${set.name} goes to XDP once ${preset} is on under L3/L4 firewall`, "warn");
                              } else {
                                toast(enabled ? `${set.name} goes to XDP` : `${set.name} stays at L7`);
                              }
                            } catch (err) {
                              toast(err.message, "bad");
                            }
                          }, `Block ${set.name} at L3`, null, { hideLabel: true }),
                  },
                  ...(category === "asn" ? [{
                    title: "Let through at L3",
                    cell: (set) => toggle(Boolean(set.xdp_pass), async (enabled) => {
                      try {
                        draw(await api.setIpSetXdp(set.category, set.file, enabled, true));
                        toast(enabled ? `${set.name} passes XDP, even through a geoblock` : `${set.name} no longer passes XDP`);
                      } catch (err) {
                        toast(err.message, "bad");
                      }
                    }, `Let ${set.name} through at L3`, null, { hideLabel: true }),
                  }] : []),
                  {
                    title: "",
                    cell: (set) => set.feed ? "" :
                      button("", async () => {
                        const sure = await confirmDialog({
                          title: `Delete ${set.name}?`,
                          body: "Rules naming this set stop matching, on every node.",
                          action: "Delete set",
                        });
                        if (!sure) return;
                        draw(await api.deleteIpSet(set.category, set.file));
                        toast(`Deleted ${set.name}`);
                      }, { name: "bx-trash", title: `Delete ${set.name}`, kind: "quiet" }),
                  },
                ],
                inCategory,
                { rowKey: (set) => set.name },
              ),
        ),
      );
    }
  }

  root.append(
    header("IP sets", "Subnet lists the WAF and XDP match clients against."),
    uploadSection(draw),
    lists,
  );

  try {
    draw(await api.ipSets());
  } catch (err) {
    lists.replaceChildren(notice("bad", "IP sets could not be loaded", err.message));
  }
  return null;
}
