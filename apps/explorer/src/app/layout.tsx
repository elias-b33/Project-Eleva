import type { Metadata } from "next";
import React from "react";
import { Footer } from "@/components/Footer";
import { Header } from "@/components/Header";
import { ElevaNetworkProvider } from "@/context/NetworkContext";
import "./globals.css";

export const metadata: Metadata = {
  title: "Project Eleva (ELV) — Post-Quantum Block Explorer",
  description:
    "Live block explorer for Project Eleva (ELV), a post-quantum Layer-1 blockchain secured by NIST FIPS 204 ML-DSA-87 signatures and SHA-384 hashing.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#06090f] text-slate-100 eleva-grid-bg flex flex-col">
        <ElevaNetworkProvider>
          <Header />
          <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
            {children}
          </main>
          <Footer />
        </ElevaNetworkProvider>
      </body>
    </html>
  );
}
