import { el } from "../../dom.js";
import { t } from "../../i18n.js";
import { advanced, durationInput, field, linesInput, numberInput, section, select, toggle } from "../../ui.js";

const GRAPHQL = {
  mode: "off", paths: [], max_depth: 12, max_cost: 5000, max_aliases: 30, max_batch: 10,
  allow_introspection: false, max_query_bytes: 32768, max_body_bytes: 1048576,
};
const GRPC = { enabled: false, methods: [], max_message_bytes: 4194304, idle_timeout_secs: 300, max_calls_per_client: 100 };

export function graphqlSection(waf, modes, touch, redraw) {
  waf.graphql = { ...GRAPHQL, ...waf.graphql };
  const config = waf.graphql;
  const set = (key) => (value) => {
    config[key] = value;
    touch();
  };
  const number = (key, label, hint) => field(label, numberInput(config[key], set(key), { min: 1 }), hint);
  return section(
    "GraphQL",
    t("Refuses queries that ask for too much before the backend runs them. The schema is not needed."),
    field(t("Mode"), select(config.mode, modes, (value) => {
      set("mode")(value);
      if (value !== "off" && !config.paths.length) config.paths = ["/graphql"];
      redraw();
    }), t("Log only records what Enforce would refuse and lets it through.")),
    config.mode === "off" ? "" : el(
      "div",
      field(t("Path prefixes"), linesInput(config.paths, set("paths"), { placeholder: "/graphql" })),
      el(
        "div.field-grid",
        number("max_depth", t("Deepest nesting"), t("Fields inside fields.")),
        number("max_cost", t("Most fields in an answer"), t("Lists count with their first, last or limit argument.")),
      ),
      toggle(config.allow_introspection, set("allow_introspection"), t("Let anyone read the schema"), t("Introspection helps developers and attackers alike.")),
      advanced(
        t("More limits"),
        el(
          "div.field-grid",
          number("max_aliases", t("Aliases")),
          number("max_batch", t("Operations in one request")),
          number("max_query_bytes", t("Longest query (bytes)")),
          number("max_body_bytes", t("Largest request (bytes)")),
        ),
      ),
      el("p.hint", t("Subscriptions over WebSocket are not checked, and file uploads (multipart) are refused.")),
    ),
  );
}

export function grpcSection(domain, touch, redraw) {
  if (domain.mode.type !== "proxy") return "";
  domain.grpc = { ...GRPC, ...domain.grpc };
  const config = domain.grpc;
  const set = (key) => (value) => {
    config[key] = value;
    touch();
  };
  return section(
    "gRPC",
    t("Passes gRPC calls to the backend over HTTP/2, streams included, and answers refused calls with gRPC errors."),
    toggle(config.enabled, (value) => {
      set("enabled")(value);
      redraw();
    }, t("Accept gRPC calls"), t("The backend has to speak HTTP/2: without TLS for http:// and with it for https://.")),
    config.enabled ? el(
      "div",
      field(t("Allowed methods"), linesInput(config.methods, set("methods"), { placeholder: "shop.v1.Orders\nshop.v1.Users/Get" }),
        t("A service, or one of its methods, per line. Empty allows all. Under Attack mode shows the listed ones no challenge.")),
      el(
        "div.field-grid",
        field(t("Largest message (bytes)"), numberInput(config.max_message_bytes, set("max_message_bytes"), { min: 1 })),
        field(t("Open calls per client"), numberInput(config.max_calls_per_client, set("max_calls_per_client"), { min: 1 })),
        field(t("End a silent call after"), durationInput(config.idle_timeout_secs, set("idle_timeout_secs"), { min: 1 })),
      ),
    ) : "",
  );
}
