import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import {
  CHALLENGE_TYPES,
  durationInput,
  editor,
  empty,
  field,
  header,
  input,
  notice,
  numberInput,
  pageLanguageOptions,
  section,
  select,
  toast,
  toggle,
} from "../../ui.js";
import { domainHref, loadDomain, missing } from "./common.js";
import { t } from "../../i18n.js";
import { previewButton, saveDomain } from "./impact.js";

const TYPES = CHALLENGE_TYPES;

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
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  }, previewButton(current, () => view));

  function draw() {
    const { challenge } = view.domain;
    const set = (key) => (value) => {
      challenge[key] = value;
      form.touch();
    };

    const usesTurnstile = (type) =>
      type === "turnstile" || (type === "managed" && challenge.managed_fallback === "turnstile");
    const turnstile = el(
      "div.section-body",
      { hidden: !usesTurnstile(challenge.active_type) },
      field(t("Site key"), input(challenge.turnstile_site_key, (value) => set("turnstile_site_key")(value || null))),
      field(
        t("Secret key"),
        input("", (value) => set("turnstile_secret_key")(value || null), {
          type: "password",
          autocomplete: "off",
          placeholder: view.turnstile_secret_set ? t("Saved. Leave empty to keep it.") : "",
        }),
      ),
    );

    const fallback = field(
      t("When the browser check is in doubt"),
      select(challenge.managed_fallback ?? "balloons", TYPES.filter(([value]) => !["js_pow", "managed"].includes(value)), (value) => {
        turnstile.hidden = value !== "turnstile";
        set("managed_fallback")(value);
      }),
      t("Most visitors pass the managed check without doing anything; the doubtful get this puzzle, and plainly automated clients nothing."),
    );
    fallback.hidden = challenge.active_type !== "managed";

    clear(body).append(
      section(
        t("Challenge"),
        null,
        field(t("Show visitors"), select(challenge.active_type, TYPES, (value) => {
          turnstile.hidden = !usesTurnstile(value);
          fallback.hidden = value !== "managed";
          set("active_type")(value);
        })),
        fallback,
        toggle(challenge.pow_first_tier, set("pow_first_tier"), t("Require proof of work before the Captcha")),
        turnstile,
      ),
      section(
        t("Clearance"),
        t("How long a solved challenge lets a visitor through."),
        field(t("Ask again after"), durationInput(challenge.clearance_cookie_ttl_secs, set("clearance_cookie_ttl_secs"))),
      ),
      section(
        t("Difficulty"),
        t("Each extra zero makes proof of work about 16 times slower."),
        el(
          "div.field-grid",
          field(t("Proof-of-work zeros"), numberInput(challenge.pow_difficulty_zeros, set("pow_difficulty_zeros"), { min: 1, max: 8 })),
          field(t("Fastest allowed answer (ms)"), numberInput(challenge.min_solve_time_ms, set("min_solve_time_ms"))),
        ),
        toggle(
          challenge.clearance_strict_transport,
          set("clearance_strict_transport"),
          t("Solve again after moving to HTTP/3"),
          t("Off keeps a solved challenge when a browser switches between HTTP/2 and HTTP/3 from the same address."),
        ),
      ),
      section(
        t("Page language"),
        t("What this domain's challenge and error pages are written in."),
        field(t("Language"), select(challenge.page_language ?? "", [["", t("As set under Settings")], ...pageLanguageOptions()], (value) => {
          challenge.page_language = value || null;
          form.touch();
        })),
      ),
      section(
        t("Exemptions"),
        t("Who never meets a challenge."),
        el("p", t("Addresses on the allow list skip every rule, challenges included. Verified uptime monitors are answered before any rule.")),
        el("p.hint", t("While Under Attack mode is on, chosen paths and IP sets can also be exempted, which keeps API clients that cannot solve a challenge working.")),
        el(
          "div.row-actions",
          el("a.button", { href: domainHref(current, "waf") }, t("Edit the allow list")),
          el("a.button", { href: domainHref(current, "settings") }, t("Under Attack exemptions")),
          el("a.button", { href: domainHref(current, "cache") }, t("Uptime monitors")),
        ),
      ),
    );
  }

  form.onDiscard(async () => {
    view = (await loadDomain(current)) ?? view;
    form.clean();
    draw();
  });
  draw();

  root.append(
    header(
      t("Challenges"),
      t("What a visitor has to solve when a rule says Challenge, JS challenge or Captcha, and how long the answer lasts."),
    ),
    body,
    form.bar,
  );
  return () => form.clean();
}
