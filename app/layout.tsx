import type { Metadata, Viewport } from "next";
import "./globals.css";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";
const TITLE = "SecRecon: defence-only AI security for systems you own";
const DESCRIPTION =
  "Read-only security checks for assets you own: verify your domain for a web and DNS scan, or watch AI agents assess lab targets. Mapped to MITRE ATT&CK and OWASP.";

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  title: TITLE,
  description: DESCRIPTION,
  applicationName: "SecRecon",
  alternates: { canonical: "/" },
  // The preview card LinkedIn and others show for a shared link. The image is app/opengraph-image.tsx.
  openGraph: { type: "website", url: "/", siteName: "SecRecon", title: TITLE, description: DESCRIPTION, locale: "en_AU" },
  twitter: { card: "summary_large_image", title: TITLE, description: DESCRIPTION },
};

export const viewport: Viewport = { themeColor: "#0a1320", colorScheme: "dark" };

// Rendered per request so Next can stamp the CSP nonce (set in proxy.ts) onto its scripts.
export const dynamic = "force-dynamic";

/** Facts only (no ratings, reviews or user counts): what the product is, for search and AI engines. */
const jsonLd = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "SoftwareApplication",
      name: "SecRecon",
      url: SITE,
      applicationCategory: "SecurityApplication",
      operatingSystem: "Web",
      description: DESCRIPTION,
      offers: { "@type": "Offer", price: "0", priceCurrency: "AUD" },
    },
    { "@type": "WebSite", name: "SecRecon", url: SITE },
  ],
};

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
      <body>
        <script
          type="application/ld+json"
          // Data, not code: escaped so no "<" can close the element.
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, "\\u003c") }}
        />
        {children}
      </body>
    </html>
  );
}
