import type { ReactNode } from "react";
import { detectFormat, highlight, type CodeFormat } from "./highlight";

/** Read-only syntax-colored block: JSON, `.conf`, share links or plain text. */
export function CodeView({
  code,
  format,
  rows,
  label,
}: {
  code: string;
  /** Defaults to detecting JSON / `.conf` / link / plain. */
  format?: CodeFormat;
  /** How many lines high it should be at least, as a `rows` attribute would. */
  rows?: number;
  label?: string;
}) {
  const tokens = highlight(code, format ?? detectFormat(code));
  const rendered: ReactNode[] = tokens.map((token, i) =>
    token.cls === null ? (
      token.text
    ) : (
      <span key={i} className={`hl-${token.cls}`}>
        {token.text}
      </span>
    ),
  );
  const minHeight = rows ? `${rows * 18 + 24}px` : undefined;
  return (
    <div className="code-box code-view mono selectable" aria-label={label} style={{ minHeight }}>
      <pre className="code-view-pre">{rendered}</pre>
    </div>
  );
}
