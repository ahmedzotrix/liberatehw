import React from "react";

interface LtrTokenProps {
  children: React.ReactNode;
  mono?: boolean;
  className?: string;
}

/**
 * Isolates Latin technical tokens, hex bytes, units, and socket addresses in LTR
 * so Arabic RTL prose never reverses byte orders or numeric units.
 */
export function LtrToken({ children, mono = false, className = "" }: LtrTokenProps) {
  const cls = ["ltr-token", mono ? "mono" : "", className].filter(Boolean).join(" ");
  return (
    <bdi dir="ltr" className={cls}>
      {children}
    </bdi>
  );
}
