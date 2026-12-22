// The text form of expression rules, the same in every panel language, so a rule copied from one
// domain or panel can be pasted into another:
//
//   # Rule name
//   OBSERVE IF header["x-api-key"] == "" THEN block
//   IF country not in ["PL", "DE"] AND NOT (user_agent contains "curl/") THEN block ELSE allow
//
// OBSERVE only counts what the rule would stop. A `# name` line names the rule after it. Values are JSON strings; a plain word such as PL or
// AS16509 may go without quotes. Pasting also takes the JSON of config.json: one rule, a list of
// them, or a domain's `waf` with `expression_rules`.

export const RULE_FIELDS = [
  "client_ip", "ip_set", "asn", "country", "source", "agent_set", "user_agent", "uri_path", "suspect", "referer", "referer_host",
  "method", "host", "http_version", "header", "cookie", "query", "ja4", "http2_fingerprint",
];
// Fields that look at one named header, cookie or query parameter, written `header["x-api-key"]`.
export const NAMED_FIELDS = new Set(["header", "cookie", "query"]);
export const RULE_ACTIONS = ["allow", "pass", "block", "challenge"];

const OPS = [
  ["eq", "=="],
  ["ne", "!="],
  ["in", "in"],
  ["not_in", "not in"],
  ["contains", "contains"],
  ["starts_with", "starts_with"],
  ["ends_with", "ends_with"],
  ["matches", "matches"],
];
const isList = (op) => op === "in" || op === "not_in";
const KEYWORDS = new Set(["and", "or", "not", "if", "then", "else", "in"]);
const quote = (value) => JSON.stringify(value);

function matchText(item) {
  const op = OPS.find(([key]) => key === item.op)?.[1] ?? item.op;
  const value = isList(item.op) ? `[${(item.values ?? []).map(quote).join(", ")}]` : quote(item.value ?? "");
  const field = item.name ? `${item.field}[${quote(item.name)}]` : item.field;
  return `${field} ${op} ${value}`;
}

export function conditionText(when) {
  switch (when.type) {
    case "match":
      return matchText(when);
    case "not":
      return when.of.type === "match" ? `NOT ${matchText(when.of)}` : `NOT (${conditionText(when.of)})`;
    default: {
      if (when.of.length === 1) return conditionText(when.of[0]);
      const join = when.type === "all" ? " AND " : " OR ";
      return when.of.map((part) => (part.type === "all" || part.type === "any") && part.of.length > 1 ? `(${conditionText(part)})` : conditionText(part)).join(join);
    }
  }
}

export function ruleText(rule) {
  return `${rule.observe ? "OBSERVE " : ""}IF ${conditionText(rule.when)} THEN ${rule.then}${rule.else ? ` ELSE ${rule.else}` : ""}`;
}

export function rulesText(rules) {
  return rules.map((rule) => `# ${rule.name}\n${ruleText(rule)}`).join("\n\n");
}

export class RuleSyntaxError extends Error {
  constructor(message, line) {
    super(line ? `${line}: ${message}` : message);
    this.line = line;
  }
}

function tokenize(text, line) {
  const tokens = [];
  let at = 0;
  while (at < text.length) {
    const rest = text.slice(at);
    const space = /^\s+/.exec(rest);
    if (space) {
      at += space[0].length;
      continue;
    }
    if (rest[0] === "\"") {
      let end = 1;
      while (end < rest.length && rest[end] !== "\"") end += rest[end] === "\\" ? 2 : 1;
      if (end >= rest.length) throw new RuleSyntaxError("a string has no closing quote", line);
      try {
        tokens.push({ kind: "string", value: JSON.parse(rest.slice(0, end + 1)) });
      } catch {
        throw new RuleSyntaxError(`${rest.slice(0, end + 1)} is not a valid string`, line);
      }
      at += end + 1;
      continue;
    }
    const symbol = /^(==|!=|\(|\)|\[|\]|,)/.exec(rest);
    if (symbol) {
      tokens.push({ kind: "symbol", value: symbol[0] });
      at += symbol[0].length;
      continue;
    }
    const word = /^[^\s"()[\],=!]+/.exec(rest) ?? [rest[0]];
    tokens.push({ kind: "word", value: word[0] });
    at += word[0].length;
  }
  return tokens;
}

function parseRuleLine(text, line) {
  const tokens = tokenize(text, line);
  let at = 0;
  const peek = () => tokens[at];
  const isWord = (token, word) => token?.kind === "word" && token.value.toLowerCase() === word;
  const isSymbol = (token, symbol) => token?.kind === "symbol" && token.value === symbol;
  const fail = (message) => {
    throw new RuleSyntaxError(message, line);
  };
  const shown = (token) => (token ? JSON.stringify(token.value) : "the end of the line");
  const expectWord = (word) => {
    if (!isWord(peek(), word)) fail(`expected ${word.toUpperCase()}, found ${shown(peek())}`);
    at += 1;
  };

  const value = () => {
    const token = peek();
    if (token?.kind === "string" || (token?.kind === "word" && !KEYWORDS.has(token.value.toLowerCase()))) {
      at += 1;
      return token.value;
    }
    return fail(`expected a value, found ${shown(token)}`);
  };

  const match = () => {
    const fieldToken = peek();
    if (fieldToken?.kind !== "word" || !RULE_FIELDS.includes(fieldToken.value.toLowerCase())) {
      fail(`expected a field (${RULE_FIELDS.join(", ")}), found ${shown(fieldToken)}`);
    }
    at += 1;
    const field = fieldToken.value.toLowerCase();
    const subject = { type: "match", field };
    if (NAMED_FIELDS.has(field)) {
      if (isSymbol(peek(), "[")) {
        at += 1;
        subject.name = value();
        if (!isSymbol(peek(), "]")) fail(`expected ], found ${shown(peek())}`);
        at += 1;
      } else if (field !== "query") fail(`${field} needs a name, such as ${field}["name"]`);
    }
    let op;
    const token = peek();
    if (isSymbol(token, "==")) op = "eq";
    else if (isSymbol(token, "!=")) op = "ne";
    else if (isWord(token, "in")) op = "in";
    else if (isWord(token, "not") && isWord(tokens[at + 1], "in")) {
      op = "not_in";
      at += 1;
    } else if (token?.kind === "word") {
      op = OPS.find(([key, written]) => key === token.value.toLowerCase() && written === key)?.[0];
    }
    if (!op) fail(`expected an operator (==, !=, in, not in, contains, starts_with, ends_with, matches), found ${shown(token)}`);
    at += 1;
    if (!isList(op)) return { ...subject, op, value: value() };
    if (!isSymbol(peek(), "[")) fail(`${op === "in" ? "in" : "not in"} takes a list such as ["a", "b"]`);
    at += 1;
    const values = [];
    while (!isSymbol(peek(), "]")) {
      values.push(value());
      if (isSymbol(peek(), ",")) at += 1;
      else if (!isSymbol(peek(), "]")) fail(`expected , or ], found ${shown(peek())}`);
    }
    at += 1;
    return { ...subject, op, values };
  };

  let condition;
  const unary = () => {
    if (isWord(peek(), "not")) {
      at += 1;
      return { type: "not", of: unary() };
    }
    if (isSymbol(peek(), "(")) {
      at += 1;
      const inner = condition();
      if (!isSymbol(peek(), ")")) fail(`expected ), found ${shown(peek())}`);
      at += 1;
      return inner;
    }
    return match();
  };
  const joined = (word, type, next) => () => {
    const parts = [next()];
    while (isWord(peek(), word)) {
      at += 1;
      parts.push(next());
    }
    // `a AND (b AND c)` reads as one list, as the editor shows it.
    const flat = parts.flatMap((part) => (part.type === type ? part.of : [part]));
    return flat.length === 1 ? flat[0] : { type, of: flat };
  };
  const conjunction = joined("and", "all", unary);
  condition = joined("or", "any", conjunction);

  const action = () => {
    const token = peek();
    if (token?.kind === "word" && RULE_ACTIONS.includes(token.value.toLowerCase())) {
      at += 1;
      return token.value.toLowerCase();
    }
    return fail(`expected an action (${RULE_ACTIONS.join(", ")}), found ${shown(token)}`);
  };

  const observe = isWord(peek(), "observe");
  if (observe) at += 1;
  expectWord("if");
  const when = condition();
  expectWord("then");
  const rule = { when, then: action() };
  if (isWord(peek(), "else")) {
    at += 1;
    rule.else = action();
  }
  if (observe) rule.observe = true;
  if (peek()) fail(`unexpected ${shown(peek())}`);
  return rule;
}

function fromJson(value) {
  const list = Array.isArray(value) ? value : Array.isArray(value?.expression_rules) ? value.expression_rules : [value];
  return list.map((rule, index) => {
    if (!rule || typeof rule !== "object" || typeof rule.when !== "object" || !RULE_ACTIONS.includes(rule.then)) {
      throw new RuleSyntaxError(`item ${index + 1} is not an expression rule with "when" and "then"`);
    }
    const copy = { name: typeof rule.name === "string" ? rule.name : "", enabled: rule.enabled !== false, when: rule.when, then: rule.then };
    if (rule.else) copy.else = rule.else;
    if (rule.observe === true) copy.observe = true;
    return copy;
  });
}

// A rule may run over several lines: every line up to the next `# name` or blank line belongs to it.
export function parseRules(text) {
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    let value;
    try {
      value = JSON.parse(trimmed);
    } catch (err) {
      throw new RuleSyntaxError(`not valid JSON: ${err.message}`);
    }
    return fromJson(value);
  }
  const rules = [];
  let name = "";
  let pending = null;
  const flush = () => {
    if (!pending) return;
    rules.push({ name: name || "", enabled: true, ...parseRuleLine(pending.text, pending.line) });
    pending = null;
    name = "";
  };
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line) {
      flush();
      return;
    }
    if (line.startsWith("#")) {
      flush();
      name = line.slice(1).trim();
      return;
    }
    if (pending) pending.text += ` ${line}`;
    else pending = { text: line, line: index + 1 };
  });
  flush();
  if (rules.length === 0) throw new RuleSyntaxError("no rule found; a rule starts with IF or OBSERVE IF");
  return rules;
}

// Names stay unique within a domain: a pasted name that is taken, or missing, gets a number.
export function uniqueNames(existing, pasted, fallback) {
  const taken = new Set(existing.map((rule) => rule.name));
  return pasted.map((rule, index) => {
    const base = rule.name.trim() || fallback(existing.length + index + 1);
    let name = base;
    for (let n = 2; taken.has(name); n += 1) name = `${base} (${n})`;
    taken.add(name);
    return { ...rule, name };
  });
}
