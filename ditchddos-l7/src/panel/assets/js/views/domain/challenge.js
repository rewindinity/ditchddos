import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import {
  CHALLENGE_TYPES,
  editor,
  empty,
  field,
  header,
  input,
  notice,
  numberInput,
  section,
  select,
  toast,
  toggle,
} from "../../ui.js";
import { domainHref, loadDomain, missing } from "./common.js";

const TYPES = CHALLENGE_TYPES;

export async function render(root, { domain: name }) {
  let view;
  try {
    view = await loadDomain(name);
  } catch (err) {
    root.append(notice("bad", "This domain could not be loaded", err.message));
    return null;
  }
  if (!view) {
    missing(root, name);
    return null;
  }
  const current = name;
  const body = el("div");
  const form = editor(async () => {
    view = await api.updateDomain(current, view.domain, view.revision);
    toast("Changes saved");
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });

  function draw() {
    const { challenge } = view.domain;
    const set = (key) => (value) => {
      challenge[key] = value;
      form.touch();
    };

    const turnstile = el(
      "div.section-body",
      { hidden: challenge.active_type !== "turnstile" },
      field("Site key", input(challenge.turnstile_site_key, (value) => set("turnstile_site_key")(value || null))),
      field(
        "Secret key",
        input("", (value) => set("turnstile_secret_key")(value || null), {
          type: "password",
          autocomplete: "off",
          placeholder: view.turnstile_secret_set ? "Saved. Leave empty to keep it." : "",
        }),
      ),
    );

    clear(body).append(
      section(
        "Challenge",
        null,
        field("Show visitors", select(challenge.active_type, TYPES, (value) => {
          turnstile.hidden = value !== "turnstile";
          set("active_type")(value);
        })),
        toggle(challenge.pow_first_tier, set("pow_first_tier"), "Require proof of work before the Captcha"),
        turnstile,
      ),
      section(
        "Difficulty",
        "Each extra zero makes proof of work about 16 times slower.",
        el(
          "div.field-grid",
          field("Proof-of-work zeros", numberInput(challenge.pow_difficulty_zeros, set("pow_difficulty_zeros"), { min: 1, max: 8 })),
          field("Fastest allowed answer (ms)", numberInput(challenge.min_solve_time_ms, set("min_solve_time_ms"))),
        ),
      ),
      section(
        "Clearance",
        "How long a solved challenge lets a visitor through.",
        field("Cookie lifetime (seconds)", numberInput(challenge.clearance_cookie_ttl_secs, set("clearance_cookie_ttl_secs"))),
        toggle(
          challenge.clearance_strict_transport,
          set("clearance_strict_transport"),
          "Solve again after moving to HTTP/3",
          "Off keeps a solved challenge when a browser switches between HTTP/2 and HTTP/3 from the same address.",
        ),
      ),
      section(
        "Exemptions",
        "Who never meets a challenge.",
        el("p", "Addresses on the allow list skip every rule, challenges included. Verified uptime monitors are answered before any rule."),
        el("p.hint", "While Under Attack mode is on, chosen paths and IP sets can also be exempted, which keeps API clients that cannot solve a challenge working."),
        el(
          "div.row-actions",
          el("a.button", { href: domainHref(current, "waf") }, "Edit the allow list"),
          el("a.button", { href: domainHref(current, "settings") }, "Under Attack exemptions"),
          el("a.button", { href: domainHref(current, "cache") }, "Uptime monitors"),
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
      "Captcha & PoW",
      "What a visitor has to solve when a rule says Challenge, JS challenge or Captcha, and how long the answer lasts.",
    ),
    body,
    form.bar,
  );
  return () => form.clean();
}
