// Syntax coloring for configs shown in the app: JSON, wg-quick-style `.conf` files
// (AmneziaWG / WireGuard), share links and plain text. Produces tokens to render as colored
// spans; joining token texts reproduces the input.

export type CodeFormat = "json" | "ini" | "link" | "text";

export type HighlightClass =
  | "key"
  | "string"
  | "number"
  | "bool"
  | "null"
  | "punct"
  | "comment"
  | "section";

export interface Token {
  /** `null` for unstyled text. */
  cls: HighlightClass | null;
  text: string;
}

/** Guess `text`'s format from its first bytes. */
export function detectFormat(text: string): CodeFormat {
  const trimmed = text.trimStart();
  if (trimmed === "") return "text";
  if (trimmed.startsWith("{")) return "json";
  if (trimmed.startsWith("[")) {
    if (firstLineIniSection(trimmed)) return "ini";
    if (isJson(text)) return "json"; // a JSON array
    if (hasIniAssignments(trimmed)) return "ini"; // inside a section, or a header with notes
    return "json"; // else a JSON array
  }
  if (looksLikeLink(trimmed)) return "link";
  if (hasIniAssignments(trimmed)) return "ini"; // `.conf` without a leading section header
  return "text";
}

/** Split `text`, highlighted as `format` (detected when omitted), into colored tokens. */
export function highlight(text: string, format: CodeFormat = detectFormat(text)): Token[] {
  if (text === "") return [];
  switch (format) {
    case "json":
      return highlightJson(text);
    case "ini":
      return highlightIni(text);
    case "link":
      return highlightLink(text);
    default:
      return [{ cls: null, text }];
  }
}

function push(out: Token[], cls: HighlightClass | null, text: string): void {
  if (text === "") return;
  const last = out[out.length - 1];
  if (cls === null && last && last.cls === null) {
    last.text += text;
  } else {
    out.push({ cls, text });
  }
}

function firstLineIniSection(trimmed: string): boolean {
  const first = (trimmed.split("\n", 1)[0] ?? "").trim();
  const match = /^\[([A-Za-z0-9 _-]+)\]$/.exec(first);
  return match !== null;
}

function isJson(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

function hasIniAssignments(trimmed: string): boolean {
  return trimmed.split("\n").some((line) => {
    const l = line.trimStart();
    if (l.startsWith("#") || l.startsWith(";")) return false;
    const eq = l.indexOf("=");
    return eq > 0 && l.slice(0, eq).trim() !== "";
  });
}

function looksLikeLink(text: string): boolean {
  const scheme = schemeLen(text);
  return scheme !== null && text.slice(scheme).startsWith("://");
}

/** Length up to the `:` of `text`'s URL scheme (`naive+https`, `vless`, ...), if it has one. */
function schemeLen(text: string): number | null {
  if (text.length === 0 || !/[A-Za-z]/.test(text[0] ?? "")) return null;
  let i = 1;
  while (i < text.length) {
    const ch = text[i] ?? "";
    if (ch === ":") return i;
    if (!/[A-Za-z0-9+.-]/.test(ch)) return null;
    i += 1;
  }
  return null;
}

function highlightJson(code: string): Token[] {
  const out: Token[] = [];
  const len = code.length;
  let i = 0;
  while (i < len) {
    const ch = code[i] ?? "";
    if (ch === '"') {
      const start = i;
      i = scanString(code, i);
      const token = code.slice(start, i);
      // A string followed by `:` names a member; anything else is a value.
      let j = i;
      while (j < len && /\s/.test(code[j] ?? "")) j += 1;
      push(out, code[j] === ":" ? "key" : "string", token);
    } else if (ch === "{" || ch === "}" || ch === "[" || ch === "]" || ch === ":" || ch === ",") {
      push(out, "punct", ch);
      i += 1;
    } else if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      i = scanNumber(code, i);
      push(out, "number", code.slice(start, i));
    } else if (code.startsWith("true", i)) {
      push(out, "bool", "true");
      i += 4;
    } else if (code.startsWith("false", i)) {
      push(out, "bool", "false");
      i += 5;
    } else if (code.startsWith("null", i)) {
      push(out, "null", "null");
      i += 4;
    } else {
      const cp = code.codePointAt(i);
      const rest = cp === undefined ? ch : String.fromCodePoint(cp);
      push(out, null, rest);
      i += rest.length;
    }
  }
  return out;
}

/** End (just past the closing `"`) of the JSON string starting at `start`. */
function scanString(code: string, start: number): number {
  let i = start + 1;
  while (i < code.length) {
    const ch = code[i];
    if (ch === "\\") i += 2;
    else if (ch === '"') return i + 1;
    else i += 1;
  }
  return i;
}

/** End of the JSON number starting at `start`. */
function scanNumber(code: string, start: number): number {
  let i = start;
  while (i < code.length && /[0-9+\-.eE]/.test(code[i] ?? "")) i += 1;
  return i;
}

function highlightIni(code: string): Token[] {
  const out: Token[] = [];
  const lines = code.split("\n");
  for (let n = 0; n < lines.length; n++) {
    let raw = lines[n] ?? "";
    let cr = false;
    if (raw.endsWith("\r")) {
      raw = raw.slice(0, -1);
      cr = true;
    }
    highlightIniLine(out, raw);
    if (cr) push(out, null, "\r");
    if (n < lines.length - 1) push(out, null, "\n");
  }
  return out;
}

function highlightIniLine(out: Token[], body: string): void {
  const trimmed = body.trimStart();
  const lead = body.length - trimmed.length;

  if (trimmed === "") {
    push(out, null, body);
    return;
  }
  if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
    push(out, null, body.slice(0, lead));
    push(out, "comment", body.slice(lead));
    return;
  }
  const trail = body.length - body.trimEnd().length;
  const core = body.slice(lead, body.length - trail);
  if (core.startsWith("[") && core.endsWith("]")) {
    push(out, null, body.slice(0, lead));
    push(out, "section", core);
    push(out, null, body.slice(body.length - trail));
    return;
  }
  const eq = body.indexOf("=");
  if (eq >= 0) {
    push(out, "key", body.slice(0, eq));
    push(out, "punct", "=");
    push(out, "string", body.slice(eq + 1));
    return;
  }
  push(out, null, body);
}

function highlightLink(text: string): Token[] {
  const out: Token[] = [];
  const scheme = schemeLen(text) ?? 0;
  const schemeText = text.slice(0, scheme);
  const rest = text.slice(scheme + 3); // skip "://"

  push(out, "key", schemeText);
  push(out, "punct", "://");

  // vmess:// payloads are base64, not URLs with a host.
  if (schemeText.toLowerCase() === "vmess") {
    push(out, "string", rest);
    return out;
  }

  const [beforeFragment, fragment] = splitOnce(rest, "#") ?? [rest, null];
  const [beforeQuery, query] = splitOnce(beforeFragment, "?") ?? [beforeFragment, null];

  push(out, "string", beforeQuery);

  if (query !== null) {
    push(out, "punct", "?");
    const pairs = query.split("&");
    for (let n = 0; n < pairs.length; n++) {
      if (n > 0) push(out, "punct", "&");
      const pair = pairs[n] ?? "";
      const kv = splitOnce(pair, "=");
      if (kv) {
        push(out, "key", kv[0]);
        push(out, "punct", "=");
        push(out, "string", kv[1]);
      } else {
        push(out, "key", pair);
      }
    }
  }
  if (fragment !== null) {
    push(out, "punct", "#");
    push(out, "string", fragment);
  }
  return out;
}

function splitOnce(text: string, sep: string): [string, string] | null {
  const i = text.indexOf(sep);
  return i < 0 ? null : [text.slice(0, i), text.slice(i + sep.length)];
}
