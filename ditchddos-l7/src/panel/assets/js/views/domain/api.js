import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import {
  durationInput,
  editor,
  field,
  header,
  input,
  linesInput,
  notice,
  numberInput,
  section,
  select,
  toast,
  toggle,
} from "../../ui.js";
import { loadDomain, missing } from "./common.js";
import { graphqlSection, grpcSection } from "./protocols.js";
import { t, tn } from "../../i18n.js";
import { previewButton, saveDomain } from "./impact.js";

const MODES = () => [
  ["off", t("Off")],
  ["log", t("Log only")],
  ["enforce", t("Enforce")],
];

const AUTH = () => [
  ["none", t("None")],
  ["api_key", t("API keys")],
  ["jwt", t("JWT")],
];

function defaults(waf) {
  waf.api ??= {};
  const apiConfig = waf.api;
  apiConfig.mode ??= "log";
  apiConfig.paths ??= [];
  apiConfig.endpoints ??= [];
  apiConfig.max_body_bytes ??= 1048576;
  return apiConfig;
}

export async function render(root, { domain: name }) {
  let view;
  try {
    view = await loadDomain(name);
  } catch (err) {
    root.append(notice("bad", t("This domain could not be loaded"), err.message));
    return null;
  }
  if (!view) {
    missing(root, name);
    return null;
  }
  const current = name;
  const body = el("div");
  const form = editor(async () => {
    view = await saveDomain(current, view);
    toast(t("Changes saved"));
    draw();
  }, previewButton(current, () => view));

  async function reload() {
    view = (await loadDomain(current)) ?? view;
    form.clean();
    draw();
  }

  function authSection(config) {
    const auth = config.auth;
    const kind = auth?.type ?? "none";
    const details = el("div.section-body");
    if (kind === "api_key") {
      const keys = auth.keys ?? [];
      const shown = el("div");
      const label = el("input.input", { type: "text", placeholder: t("Key name") });
      details.append(
        field(t("Header"), input(auth.header ?? "x-api-key", (value) => {
          auth.header = value;
          form.touch();
        })),
        keys.length
          ? el("ul", keys.map((key) => el("li", el("span", key.name), " ", el("button.button.small", {
            type: "button",
            onclick: () => {
              auth.keys = auth.keys.filter((other) => other !== key);
              form.touch();
              draw();
            },
          }, t("Remove")))))
          : el("p.hint", t("No keys yet.")),
        el("div.row-actions", label, el("button.button", {
          type: "button",
          onclick: async () => {
            if (form.dirty) {
              toast(t("Save or discard your changes first"));
              return;
            }
            try {
              const created = await api.createApiKey(current, label.value);
              await reload();
              clear(shown).append(notice("ok", t("Copy this key now"), el("code", created.key), null));
            } catch (err) {
              toast(err.message);
            }
          },
        }, t("Create key"))),
        shown,
        el("p.hint", t("Only a digest of each key is stored, so a key is shown once when it is made.")),
      );
    } else if (kind === "jwt") {
      const text = (key) => (value) => {
        auth[key] = value || null;
        form.touch();
      };
      details.append(
        field(t("JWKS URL"), input(auth.jwks_url, text("jwks_url")), t("Keys for RS256 and ES256 tokens. Fetched through the outbound guard and cached for ten minutes.")),
        field(t("HS256 secret"), input("", text("hs256_secret"), {
          type: "password",
          autocomplete: "off",
          placeholder: view.domain.waf.api?.auth?.type === "jwt" ? t("Saved. Leave empty to keep it.") : "",
        })),
        field(t("Issuer"), input(auth.issuer, text("issuer"))),
        field(t("Audience"), input(auth.audience, text("audience"))),
        field(t("Clock leeway"), durationInput(auth.leeway_secs ?? 60, (value) => {
          auth.leeway_secs = value;
          form.touch();
        })),
        toggle(auth.require_exp ?? true, (value) => {
          auth.require_exp = value;
          form.touch();
        }, t("Require an expiry"), t("Tokens without an exp claim are refused, since they would never expire.")),
      );
    }
    return section(
      t("Authentication"),
      t("Callers prove who they are at the edge, so a request without a valid key or token never reaches the backend."),
      field(t("Method"), select(kind, AUTH(), (value) => {
        config.auth = value === "none" ? null
          : value === "api_key" ? { type: "api_key", header: "x-api-key", keys: [] }
            : { type: "jwt", leeway_secs: 60, require_exp: true };
        form.touch();
        draw();
      })),
      details,
    );
  }

  function limitSection(config) {
    const limit = config.limit;
    const fields = el("div.section-body", { hidden: !limit });
    if (limit) {
      const set = (key) => (value) => {
        limit[key] = value;
        form.touch();
      };
      fields.append(
        field(t("Requests"), numberInput(limit.requests, set("requests"), { min: 1 })),
        field(t("Counted over"), durationInput(limit.window_secs, set("window_secs"), { min: 1 })),
        field(t("Callers tracked at once"), numberInput(limit.max_subjects ?? 100000, set("max_subjects"), { min: 1 })),
      );
    }
    return section(
      t("Limit per caller"),
      t("Counts each API key or token subject wherever it connects from. Without authentication it counts per address."),
      field(t("Enabled"), select(limit ? "on" : "off", [["off", t("Off")], ["on", t("On")]], (value) => {
        config.limit = value === "on" ? { requests: 600, window_secs: 60, max_subjects: 100000 } : null;
        form.touch();
        draw();
      })),
      fields,
    );
  }

  function contractSection(config) {
    const file = el("input", { type: "file", accept: ".json,application/json" });
    const count = config.endpoints.length;
    return section(
      t("Contract"),
      t("Endpoints from an OpenAPI 3 document. In Enforce mode an unknown path answers 404, a wrong method 405 and a body that breaks the schema 400."),
      el("p", count ? tn(count, "{n} endpoint", "{n} endpoints") : t("No contract: every path and method is accepted.")),
      el("div.row-actions", file, el("button.button", {
        type: "button",
        onclick: async () => {
          const chosen = file.files?.[0];
          if (!chosen) return;
          if (form.dirty) {
            toast(t("Save or discard your changes first"));
            return;
          }
          try {
            const document = JSON.parse(await chosen.text());
            const result = await api.importOpenApi(current, document);
            toast(tn(result.endpoints, "Imported {n} endpoint", "Imported {n} endpoints"));
            await reload();
          } catch (err) {
            toast(err.message);
          }
        },
      }, t("Import OpenAPI")), count ? el("button.button", {
        type: "button",
        onclick: () => {
          config.endpoints = [];
          form.touch();
          draw();
        },
      }, t("Remove the contract")) : null),
      el("p.hint", t("Only JSON documents are read; convert a YAML document first.")),
    );
  }

  function draw() {
    const config = defaults(view.domain.waf);
    clear(body).append(
      section(
        t("API paths"),
        t("Requests under these prefixes are checked here. Under Attack mode never shows them a challenge page."),
        field(t("Mode"), select(config.mode, MODES(), (value) => {
          config.mode = value;
          form.touch();
        }), t("Log only records what Enforce would refuse and lets it through.")),
        field(t("Path prefixes"), linesInput(config.paths, (value) => {
          config.paths = value;
          form.touch();
        }, { placeholder: "/api/" })),
        field(t("Largest body checked (bytes)"), numberInput(config.max_body_bytes, (value) => {
          config.max_body_bytes = value;
          form.touch();
        }, { min: 1 })),
      ),
      contractSection(config),
      authSection(config),
      limitSection(config),
      graphqlSection(view.domain.waf, MODES(), form.touch, draw),
      grpcSection(view.domain, form.touch, draw),
    );
  }

  form.onDiscard(reload);
  draw();

  root.append(
    header(
      t("API protection"),
      t("The contract of this domain's API, who may call it and how often per caller."),
    ),
    body,
    form.bar,
  );
  return () => form.clean();
}
