import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecRecon console",
  description:
    "Defence-only AI security console — run a multi-agent scan of your own AI app, review findings mapped to MITRE ATT&CK, ATLAS and OWASP LLM Top 10, and approve hardening.",
};

// Rendered per request so Next can stamp the CSP nonce (set in proxy.ts) onto its scripts.
export const dynamic = "force-dynamic";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Hanken+Grotesk:wght@500;600&family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,500;1,6..72,400&family=IBM+Plex+Mono:wght@400;500&display=swap"
          rel="stylesheet"
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
