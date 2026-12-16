import { Fragment } from "react";

interface BidiTextProps {
  text: string;
}

/**
 * Renders localized text containing Unicode LRI/PDI (\u2066...\u2069) spans as explicit
 * DOM `<bdi dir="ltr">` elements so units (`8 B`, `0.01 kg`, `16..30 °C`) and leading-dot
 * extensions (`.hwspec`, `.pcapng`, `.hwtwin`) never flip in Chromium Arabic RTL layouts.
 */
export function BidiText({ text }: BidiTextProps) {
  if (!text.includes("\u2066")) {
    return <>{text}</>;
  }
  const parts = text.split(/(\u2066[^\u2069]+\u2069)/g);
  return (
    <>
      {parts.map((part, idx) => {
        if (part.startsWith("\u2066") && part.endsWith("\u2069")) {
          const inner = part.slice(1, -1);
          return (
            <bdi key={idx} dir="ltr" className="ltr-inline">
              {inner}
            </bdi>
          );
        }
        return <Fragment key={idx}>{part}</Fragment>;
      })}
    </>
  );
}
