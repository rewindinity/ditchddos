const SVG_NS = "http://www.w3.org/2000/svg";

function append(parent, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

function assign(node, props) {
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) {
      node.addEventListener(key.slice(2), value);
    } else if (key === "value" || key === "checked" || key === "disabled") {
      node[key] = value;
    } else {
      node.setAttribute(key, value === true ? "" : value);
    }
  }
}

function parts(spec) {
  const [tag, ...classes] = spec.split(".");
  return { tag: tag || "div", classes };
}

// Text always becomes a text node, because much of what this panel shows was chosen by attackers.
export function el(spec, props, ...children) {
  const { tag, classes } = parts(spec);
  const node = document.createElement(tag);
  if (classes.length) node.className = classes.join(" ");
  const isProps =
    props !== null &&
    typeof props === "object" &&
    !(props instanceof Node) &&
    !Array.isArray(props);
  if (isProps) assign(node, props);
  append(node, isProps ? children : [props, ...children]);
  return node;
}

export function svg(tag, props, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  append(node, children);
  return node;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

export function icon(name) {
  return el(`i.bx.${name}`, { "aria-hidden": "true" });
}
