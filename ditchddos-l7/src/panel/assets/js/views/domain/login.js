import { el } from "../../dom.js";
import { button, durationInput, field, input, notice, numberInput, section, segmented, select, verdictControl } from "../../ui.js";
import { count } from "../../format.js";
import { t } from "../../i18n.js";

const MODES = [["off", t("Off")], ["observe", t("Observe")], ["on", t("On")]];
const MATCHES = [["exact", t("Exact")], ["prefix", t("Prefix")], ["regex", t("Regex")]];
const SOURCES = [["body", t("Form or JSON field")], ["basic", t("HTTP Basic user")]];

const DEFAULTS = {
  mode: "off",
  window_secs: 900,
  account_failures: 10,
  account_action: "challenge",
  client_failures: 20,
  client_action: "drop",
};

const newEndpoint = () => ({
  path: "",
  match_type: "exact",
  method: "POST",
  account_from: "body",
  account_field: "username",
  failure_statuses: [401, 403],
});

export function loginSection(view, touch, redraw) {
  const { waf } = view.domain;
  const login = { ...DEFAULTS, ...waf.login, endpoints: waf.login?.endpoints ?? [] };
  const changed = () => {
    waf.login = login;
    touch();
  };
  const set = (key) => (value) => {
    login[key] = value;
    changed();
  };
  const cell = (endpoint, key, props) => input(endpoint[key] ?? "", (value) => {
    endpoint[key] = value.trim();
    changed();
  }, { class: "input mono", ...props });

  const endpoints = login.endpoints.length === 0
    ? el("p.hint", t("No sign-in address yet."))
    : login.endpoints.map((endpoint, index) => el(
        "div.field-grid",
        field(t("Path"), cell(endpoint, "path", { placeholder: "/login" })),
        field(t("Match type"), select(endpoint.match_type, MATCHES, (value) => { endpoint.match_type = value; changed(); })),
        field(t("Method"), cell(endpoint, "method")),
        field(t("Account name"), select(endpoint.account_from, SOURCES, (value) => { endpoint.account_from = value; changed(); redraw(); })),
        endpoint.account_from === "body" ? field(t("Field"), cell(endpoint, "account_field", { placeholder: "user.email" })) : "",
        field(t("Failed when the status is"), input(endpoint.failure_statuses.join(", "), (value) => {
          endpoint.failure_statuses = value.split(/[\s,]+/).filter(Boolean).map(Number);
          changed();
        }, { class: "input mono" })),
        field(t("or it redirects to"), cell(endpoint, "failure_location", { placeholder: "error=1" })),
        button(t("Remove"), () => {
          login.endpoints.splice(index, 1);
          changed();
          redraw();
        }, { name: "bx-x" }),
      ));

  const observed = ["login:account", "login:client"].reduce((sum, rule) => sum + (view.observed?.[rule] ?? 0), 0);
  return section(
    t("Login protection"),
    t("Counts failed sign-ins by what the backend answers. An account guessed from many addresses is caught too."),
    segmented(login.mode, MODES, (value) => {
      set("mode")(value);
      redraw();
    }, t("Login protection")),
    login.mode === "off" && login.endpoints.length === 0 ? "" : [
    login.mode === "observe" ? notice("info", t("Only observing"), t("{n} sign-ins would have been stopped since the start.", { n: count(observed) })) : "",
    el("div.field-groups", endpoints),
    button(t("Add a sign-in address"), () => {
      login.endpoints.push(newEndpoint());
      changed();
      redraw();
    }, { name: "bx-plus" }),
    el(
      "div.field-grid",
      field(t("Failures of one account"), numberInput(login.account_failures, set("account_failures"), { min: 0 }), t("From any address. 0 switches this off.")),
      field(t("Then"), verdictControl(login.account_action, set("account_action"), t("After too many failures of one account"), { allow: ["challenge", "js", "captcha", "drop"] }), t("Refusing lets anyone lock an account out by failing on it; a challenge does not.")),
      field(t("Failures of one client"), numberInput(login.client_failures, set("client_failures"), { min: 0 }), t("On any account. 0 switches this off.")),
      field(t("Then"), verdictControl(login.client_action, set("client_action"), t("After too many failures of one client"), { allow: ["challenge", "js", "captcha", "drop", "full-drop"] })),
      field(t("Counted over"), durationInput(login.window_secs, set("window_secs"), { min: 1 })),
    ),
    ],
  );
}
