# Marketing action plan: SecRecon

## Status (2026-12-15)

George's call: marketing is not a goal, so keep what is cheap and useful and
skip the rest.

- **Applied:** link preview (title, description, Open Graph and Twitter
  tags, 1200x630 image), canonical URL, icon, apple icon, manifest, theme
  colour, `robots.txt`, `sitemap.xml`, `/login` noindex, and JSON-LD
  (`SoftwareApplication` and `WebSite` only; `Organization` dropped). Fonts are
  unchanged.
- **Skipped on purpose:** analytics and launch measurement, ads, Search
  Console and Bing, new pages and copy (What SecRecon is, FAQ, About,
  Privacy), the `next/font` change, the content and backlink plan.
- **Still worth doing before posting:** run LinkedIn Post Inspector on the
  live URL (item C), and re-date the self-test authorisation (item I).

The rest of this file is the original plan, kept for reference.

Goes with `MARKETING-AUDIT.md`. Ordered by impact for the LinkedIn launch.
Effort: S = under an hour, M = a few hours, L = a day or more.

**Do first:** the link preview (item 1). It is what every LinkedIn reader sees.

## Code (I can do now, on your go-ahead)

| # | Fix | Effort | Impact |
|---|---|---|---|
| 1 | Open Graph and Twitter tags, preview image, canonical, `metadataBase` | S | High: the LinkedIn card |
| 2 | Icon, apple icon, manifest, theme colour | S | Medium: tab and share icons |
| 3 | `robots.txt`, `sitemap.xml`, `/login` set to noindex | S | Medium: clean indexing |
| 4 | JSON-LD (`SoftwareApplication`, `Organization`, `WebSite`) | S | Medium: entity clarity for search and AI |
| 5 | Fonts through `next/font` (self-hosted) | S | Low to medium: faster first paint, one less third party |
| 6 | "What SecRecon is" passage and FAQ on `/`, plus `/about`, `/privacy`, contact | M | High for trust and AI citation. **Copy needs your approval.** |
| 7 | Launch measurement (after your decision, see "Needs you") | S | High: know whether the post worked |

The files below are complete and use only built-in Next.js 16 features (the
Metadata API, `next/og`, `next/font`). They have not been applied to the app:
this was an audit. They were checked in a throwaway clone:
- they type-check and the production build is clean;
- a public-mode server then served every Open Graph and Twitter tag, the
  canonical URL, the JSON-LD, a 1200x630 PNG preview image, the icons, the
  manifest, `robots.txt` and `sitemap.xml`;
- `/login` was marked noindex.

The font token change in `globals.css` was not tried there.

**Draft copy for your approval** (used in items 1 and 4). It makes no claims
beyond what the product does today:

- Title: `SecRecon: defence-only AI security for systems you own` (55 characters)
- Description: `Assess your own web, AI, identity and code assets read-only, see findings mapped to MITRE ATT&CK, ATLAS and OWASP LLM Top 10, and approve every fix. Free demo.` (158 characters)

### 1 and 2. `app/layout.tsx` (full file, replaces the current one)

```tsx
import type { Metadata, Viewport } from "next";
import { Hanken_Grotesk, Newsreader, IBM_Plex_Mono } from "next/font/google";
import "./globals.css";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";
const TITLE = "SecRecon: defence-only AI security for systems you own";
const DESCRIPTION =
  "Assess your own web, AI, identity and code assets read-only, see findings mapped to MITRE ATT&CK, ATLAS and OWASP LLM Top 10, and approve every fix. Free demo.";

const display = Hanken_Grotesk({ subsets: ["latin"], weight: ["500", "600"], variable: "--font-display", display: "swap" });
const body = Newsreader({ subsets: ["latin"], weight: ["400", "500"], style: ["normal", "italic"], variable: "--font-body", display: "swap" });
const mono = IBM_Plex_Mono({ subsets: ["latin"], weight: ["400", "500"], variable: "--font-mono", display: "swap" });

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  title: TITLE,
  description: DESCRIPTION,
  applicationName: "SecRecon",
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    url: "/",
    siteName: "SecRecon",
    title: TITLE,
    description: DESCRIPTION,
    locale: "en_AU",
  },
  twitter: { card: "summary_large_image", title: TITLE, description: DESCRIPTION },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = { themeColor: "#0a1320", colorScheme: "dark" };

// Rendered per request so Next can stamp the CSP nonce (set in proxy.ts) onto its scripts.
export const dynamic = "force-dynamic";

/** Facts only: no ratings, reviews or user counts. Mirrors the visible page. */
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
    { "@type": "Organization", name: "Reddara Labs", url: "https://georgemridun.dev" },
    { "@type": "WebSite", name: "SecRecon", url: SITE },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${display.variable} ${body.variable} ${mono.variable}`}>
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
```

With `next/font`, point the three font tokens in `app/globals.css` at the
variables (`var(--font-display)`, `var(--font-body)`, `var(--font-mono)`, each
followed by its current fallback stack). Then remove
`https://fonts.googleapis.com` and `https://fonts.gstatic.com` from the CSP in
`proxy.ts`. If you would rather keep the fonts as they are, keep the old
`<head>` links and drop the three `next/font` lines; everything else in this
file still applies.

Check the organisation name and URL in the JSON-LD before publishing; they
are taken from the scope manifest ("Reddara Labs") and your site.

### 1. `app/opengraph-image.tsx` (new)

```tsx
import { ImageResponse } from "next/og";

export const alt = "SecRecon: defence-only AI security for systems you own";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function Image() {
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", flexDirection: "column", justifyContent: "space-between", background: "#0a1320", color: "#efe9da", padding: "72px 80px", fontFamily: "sans-serif" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          <div style={{ width: 64, height: 64, background: "#c9a54f", color: "#0a1320", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 40, fontWeight: 700 }}>S</div>
          <div style={{ fontSize: 40, fontWeight: 600 }}>SecRecon</div>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          <div style={{ fontSize: 64, fontWeight: 600, lineHeight: 1.1, maxWidth: 980 }}>Defence-only AI security for systems you own</div>
          <div style={{ fontSize: 30, color: "#d8d2c2", maxWidth: 980 }}>Findings mapped to MITRE ATT&amp;CK, ATLAS and OWASP LLM Top 10. Nothing changes until you approve it.</div>
        </div>
        <div style={{ display: "flex", height: 6, width: 240, background: "#c9a54f" }} />
      </div>
    ),
    size,
  );
}
```

`app/twitter-image.tsx` is not needed: X falls back to the Open Graph image,
and the `twitter` metadata above sets the large card.

### 2. `app/icon.svg` (new)

```svg
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#c9a54f"/><text x="32" y="45" font-family="Helvetica, Arial, sans-serif" font-size="40" font-weight="700" text-anchor="middle" fill="#0a1320">S</text></svg>
```

### 2. `app/apple-icon.tsx` (new)

```tsx
import { ImageResponse } from "next/og";

export const size = { width: 180, height: 180 };
export const contentType = "image/png";

export default function AppleIcon() {
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", alignItems: "center", justifyContent: "center", background: "#c9a54f", color: "#0a1320", fontSize: 112, fontWeight: 700 }}>S</div>
    ),
    size,
  );
}
```

### 2. `app/manifest.ts` (new)

```ts
import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "SecRecon",
    short_name: "SecRecon",
    description: "Defence-only AI security for systems you own.",
    start_url: "/",
    display: "standalone",
    background_color: "#0a1320",
    theme_color: "#0a1320",
    icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml" }],
  };
}
```

### 3. `app/robots.ts` (new)

```ts
import type { MetadataRoute } from "next";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";

export default function robots(): MetadataRoute.Robots {
  return {
    // Search and AI crawlers are welcome on the public page. The API and the sign-in page are not content.
    rules: [{ userAgent: "*", allow: "/", disallow: ["/api/", "/login"] }],
    sitemap: `${SITE}/sitemap.xml`,
  };
}
```

This allows all AI crawlers (GPTBot, ClaudeBot, PerplexityBot and others).
Blocking any of them is your business decision. Say if you want a crawler
blocked and I will list it by name.

### 3. `app/sitemap.ts` (new)

```ts
import type { MetadataRoute } from "next";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";

export default function sitemap(): MetadataRoute.Sitemap {
  return [{ url: `${SITE}/`, changeFrequency: "weekly", priority: 1 }];
}
```

Add `/about` and `/privacy` here once they exist.

### 3. `app/login/layout.tsx` (new)

```tsx
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Sign in | SecRecon", robots: { index: false, follow: false } };

export default function LoginLayout({ children }: { children: React.ReactNode }) {
  return children;
}
```

### 6. Content (drafts after your approval)

- **On `/`, above the first-run panel:** a 60 to 100 word "What SecRecon is"
  passage. It should cover: who it is for, what it checks (web surface, email
  DNS, AI apps, identity, code), the safety model (scope and ownership check,
  read-only, approval for every change), and that the demo runs on bundled
  practice targets.
- **FAQ, as visible questions:**
  - Is it safe to try?
  - Can I scan any website?
  - What happens to my data?
  - Which frameworks does it map to?
  - Does it fix things automatically?

  Then add `FAQPage` JSON-LD that mirrors the visible text exactly.
- **`/about`:** who built it, why, and a link to your LinkedIn.
- **`/privacy`:** what is collected (domain, signatory name, results), why,
  the 7-day deletion, that only the lab self-test is sent to NVIDIA, the one
  strictly necessary cookie, and how to contact you.

## Needs you

| # | Step | Effort | Impact |
|---|---|---|---|
| A | Approve or edit the draft title and description above. | S | Needed for items 1 and 4 |
| B | Decide on measurement: (a) a cookieless counter such as Plausible, Umami or Cloudflare Web Analytics; (b) a server-side count only, with no third party; or (c) nothing. (a) and (b) need no consent banner. Google Analytics would add a consent banner and Consent Mode. | S | High |
| C | After deploy, run LinkedIn Post Inspector (linkedin.com/post-inspector) on the live URL. It shows the card and clears LinkedIn's cache. | S | High |
| D | Post with `?utm_source=linkedin&utm_medium=social&utm_campaign=launch`. | S | Medium |
| E | Google Search Console: add a Domain property for `georgemridun.dev` (DNS TXT), submit `https://secrecon.georgemridun.dev/sitemap.xml`, and review the Pages report a week later. | S | Medium |
| F | Bing Webmaster Tools: import from Search Console and submit the sitemap. Bing's index feeds ChatGPT search and Copilot. | S | Medium |
| G | Run PageSpeed Insights on the live URL (mobile) and send me the LCP, INP and CLS figures. | S | Medium |
| H | Make the name and one-line description identical on the LinkedIn post, your LinkedIn profile's featured section and, if you publish it, the GitHub repository. | S | Medium for AI engines |
| I | Done 2026-12-15: `authorization/scope.example.yaml` re-dated; the self-test authorisation now expires 2027-12-15. Re-date it again before then. | S | High later: the demo disappears after that date |

## Ongoing

- A week after the post, ask ChatGPT, Perplexity, Claude and Google AI Mode:
  - "defence-only AI security scanner",
  - "map findings to MITRE ATLAS",
  - "Essential Eight self assessment tool".

  Record whether SecRecon is mentioned. Expect not at first: citations follow
  third-party mentions.
- **First content to write, in order:**
  1. "How SecRecon keeps scans authorised" (the safety model).
  2. "Mapping AI app risks to MITRE ATLAS and OWASP LLM Top 10".
  3. "Essential Eight evidence from a read-only scan".
  4. A "SecRecon vs running separate scanners" comparison. Only make claims
     you can show.
- **Places to be mentioned:**
  - a Show HN or Product Hunt launch, once the repository or demo is public,
  - the OWASP and MITRE ATLAS community channels,
  - Australian security communities (AISA).
- Re-run this audit after deploy to fill in the NOT CHECKED rows.
