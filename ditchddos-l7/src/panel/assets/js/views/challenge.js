import { api } from "../api.js";
import { clear, el } from "../dom.js";
import {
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
} from "../ui.js";
import { addDomainLink, domainPicker } from "./picker.js";

const TYPES = [
  ["js_pow", "Invisible proof of work"],
  ["total_basic", "I'm not a robot"],
  ["math", "Math problem"],
  ["color", "Pick a color"],
  ["balloons", "Pop the balloons"],
  ["turnstile", "Cloudflare Turnstile"],
];

export async function render(root, [name]) {
  let domains;
  try {
    domains = await api.domains();
  } catch (err) {
    root.append(notice("bad", "Domains could not be loaded", err.message));
    return null;
  }
  if (domains.length === 0) {
    root.append(header("Captcha & PoW"), empty("No domains yet", "Add a domain to choose its challenge.", addDomainLink()));
    return null;
  }

  let view = domains.find(({ domain }) => domain.domain === name) ?? domains[0];
  const current = view.domain.domain;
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
    );
  }

  form.onDiscard(async () => {
    const fresh = await api.domains();
    view = fresh.find(({ domain }) => domain.domain === current);
    form.clean();
    draw();
  });
  draw();

  root.append(
    header(
      "Captcha & PoW",
      "What a visitor has to solve when a rule says Challenge.",
      domainPicker(domains, current, "challenge"),
    ),
    body,
    form.bar,
  );
  return () => form.clean();
}
