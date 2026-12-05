"use client";

import React, { useCallback, useState } from "react";
import { Check, Copy } from "lucide-react";

interface CopyButtonProps {
  value: string;
  label?: string;
  className?: string;
  size?: "sm" | "md";
}

export function CopyButton({
  value,
  label,
  className = "",
  size = "sm",
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = useCallback(
    async (e: React.MouseEvent<HTMLButtonElement>) => {
      e.preventDefault();
      e.stopPropagation();
      try {
        await navigator.clipboard.writeText(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1600);
      } catch {
        // Fallback for non-secure contexts
        try {
          const textarea = document.createElement("textarea");
          textarea.value = value;
          textarea.style.position = "fixed";
          textarea.style.opacity = "0";
          document.body.appendChild(textarea);
          textarea.select();
          document.execCommand("copy");
          document.body.removeChild(textarea);
          setCopied(true);
          setTimeout(() => setCopied(false), 1600);
        } catch {
          // Clipboard unavailable.
        }
      }
    },
    [value]
  );

  const iconClass = size === "md" ? "h-4 w-4" : "h-3.5 w-3.5";

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? "Copied!" : `Copy ${label ?? "value"}`}
      aria-label={copied ? "Copied to clipboard" : `Copy ${label ?? "value"}`}
      className={`inline-flex items-center gap-1.5 rounded-md border border-slate-700/70 bg-slate-900/80 px-2 py-1 text-xs font-medium text-slate-300 transition hover:border-cyan-500/50 hover:bg-slate-800 hover:text-cyan-200 focus:outline-none focus:ring-2 focus:ring-cyan-500/40 ${className}`}
    >
      {copied ? (
        <Check className={`${iconClass} text-emerald-400`} />
      ) : (
        <Copy className={iconClass} />
      )}
      {label ? <span>{copied ? "Copied" : label}</span> : null}
    </button>
  );
}
