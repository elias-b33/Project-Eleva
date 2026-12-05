import React from "react";
import Link from "next/link";
import { Compass } from "lucide-react";

export default function NotFound() {
  return (
    <div className="mx-auto my-16 max-w-lg rounded-2xl border border-slate-800/90 bg-[#0b111c] p-8 text-center shadow-xl shadow-black/30">
      <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/10 text-cyan-300">
        <Compass className="h-6 w-6" />
      </div>
      <h1 className="mt-4 text-xl font-bold text-white">Page Not Found</h1>
      <p className="mt-2 text-sm text-slate-400">
        The requested explorer route does not exist. Use the header search bar to
        look up a block height, 96-char SHA-384 hash, or Bech32m address.
      </p>
      <div className="mt-6">
        <Link
          href="/"
          className="inline-flex items-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/25"
        >
          Return to Dashboard
        </Link>
      </div>
    </div>
  );
}
