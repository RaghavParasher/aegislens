import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AegisLens — AI Threat, Phishing & Supply-Chain Security Analyzer",
  description:
    "Multi-surface cybersecurity analyzer detecting lookalike phishing domains, OWASP LLM prompt injections, and npm supply-chain typosquatting."
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#05080f] font-sans text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
