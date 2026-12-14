# Marketing readiness audit: SecRecon

Date: 2026-12-15. Mode: audit (read-only; nothing in the app was changed).
Audited: the code in this repository, the HTML that the app serves locally
(`curl http://localhost:3000/`) and the production build. **The app is not
deployed yet**, so nothing that needs the live URL could be measured: Core Web
Vitals field data, HTTPS and host redirects, Search Console, the Rich Results
Test and LinkedIn's Post Inspector are all marked NOT CHECKED, never passed.

## Context (inferred, no marketing-context file exists)

- **Product:** a defence-only AI security tool. It assesses systems you own,
  maps findings to MITRE ATT&CK, ATLAS and the OWASP LLM Top 10, and proposes
  fixes that a person approves.
- **Business type:** software tool shown as a free public demo, not yet sold.
- **Channel:** a LinkedIn post linking to the public demo. No paid ads.
- **Target audience:** security and IT leaders; Australian angle (Essential
  Eight report).
- **Primary conversion:** a visitor opens the example run or starts a live run.
  Secondary: they scan their own domain.
- **Planned production URL:** `https://secrecon.georgemridun.dev`
  (from `deploy/Caddyfile.snippet`).
- **Stack:** Next.js 16 app router, server-rendered on every request (needed for
  the CSP nonce), one public route `/`, plus `/login` (unused in public mode)
  and `/api/*`.

## Verdict: Ready with fixes

There is no P0 blocker. The page is server-rendered, so search engines, AI
crawlers and LinkedIn see its text without running JavaScript, and missing
pages return a real 404. The low score comes from basics that are simply
absent:

- no link-preview tags or image,
- no icon,
- no robots.txt or sitemap,
- no structured data,
- no privacy notice,
- no way to measure the launch.

All of the code items take about half a day.

**Single most important fix:** add Open Graph and Twitter tags with a
1200x630 preview image. Without them, the LinkedIn post shows a bare link with
a generic or empty card, which is the first and only thing most of your
audience will see.

Passing this audit makes the site eligible to rank, be cited and be previewed
well. Actual rankings and AI citations still depend on content and on other
sites mentioning SecRecon.

## Scores

Ads readiness does not apply: no paid ads are planned, and the skill rules
say not to add tracking for a platform you do not use. Its 10 points are left
out, and the total is scaled over the remaining 90.

| Category | Weight | Score | Weighted |
|---|---|---|---|
| Crawlability and rendering | 20 | 55 | 11.0 |
| Performance and mobile (code review only; field data NOT CHECKED) | 10 | 65 | 6.5 |
| On-page and meta | 15 | 25 | 3.8 |
| Structured data | 10 | 0 | 0.0 |
| AEO / GEO | 15 | 20 | 3.0 |
| Search Console and indexing (NOT CHECKED: not deployed) | 5 | 0 | 0.0 |
| Analytics and consent | 10 | 0 | 0.0 |
| Ads readiness | 10 | n/a | excluded |
| Content and growth | 5 | 15 | 0.8 |
| **Overall** | **90** | | **25.1 / 90 = 28 / 100** |

## What already works

- `/` is server-rendered. The raw HTML contains the page copy, the navigation
  and the "Open an example run" call to action.
- There is exactly one `<h1>`, `lang="en"` and a viewport meta tag. The
  browser walkthrough found no horizontal scroll at 390px.
- Unknown pages return a real 404.
- There are no images that need optimising.
- Strong security headers, with no `X-Robots-Tag` blocking indexing.
- No tracking runs before consent; the only cookie is the strictly necessary
  workspace cookie.

## Findings

| Sev | Category | File / URL | Evidence | Fix |
|---|---|---|---|---|
| P1 | On-page and meta | `app/layout.tsx` | No `og:*` or `twitter:*` tags in the served HTML; no `opengraph-image`. | Add `metadataBase`, `openGraph`, `twitter` metadata and `app/opengraph-image.tsx` (1200x630). |
| P1 | On-page and meta | `app/layout.tsx` | Title is "SecRecon console" (16 characters, says nothing about the product). The description refers to "your own AI app", which undersells what it does now. | Use a descriptive title and description (draft in the action plan; needs your approval). |
| P1 | On-page and meta | `app/` | `/favicon.ico` returns 404; there is no icon, apple-touch-icon, manifest or theme colour. Browser tabs and saved links show a blank icon. | Add `app/icon.svg`, `app/apple-icon.tsx`, `app/manifest.ts` and the `viewport.themeColor` export. |
| P1 | Crawlability | `/robots.txt` | 404. Crawlers default to "allow all", including `/api/*` and `/login`. | Add `app/robots.ts`: allow `/`, disallow `/api/` and `/login`, point to the sitemap. |
| P1 | Crawlability | `/sitemap.xml` | 404. | Add `app/sitemap.ts` listing `/`. |
| P1 | Crawlability | `app/layout.tsx` | No canonical URL. | `alternates.canonical: "/"` with `metadataBase`. |
| P1 | Crawlability | `app/login/page.tsx` | `/login` is indexable, although it is meaningless in public mode. | `robots: { index: false }` on the login page. |
| P1 | Crawlability | `proxy.ts` | The production 503 refusal (sign-in off, no public flag) also covers `/robots.txt`, `/sitemap.xml` and the preview image. A private deployment would therefore look broken to crawlers. In public mode they are served. | Expected for a private box. For the public demo, nothing to do. |
| P1 | Structured data | `app/layout.tsx` | No JSON-LD. | Add `SoftwareApplication` (free offer, no ratings), `Organization` and `WebSite`. |
| P1 | AEO / GEO | `/` | The first sentence a crawler or AI engine reads is "Where the estate stands, what links together, and what needs your decision." Nothing on the page says what SecRecon is, who it is for, or what it checks. | Add a short visible "What SecRecon is" passage (40 to 150 words) and an FAQ. Copy needs your approval. |
| P1 | AEO / GEO | site | No about page, author, privacy notice, terms or contact. These are basic trust signals, and AI engines weigh them. | Add `/about` (who built it and why), `/privacy` and a contact route. |
| P1 | Analytics | site | No measurement at all. You will not know how many people opened the demo from LinkedIn or ran the example. | Decide: a cookieless counter (Plausible, Umami or Cloudflare Web Analytics) or a server-side count of `/api/sample` and `/api/engagement` calls. **Needs your decision.** |
| P1 | Analytics | UTMs | The LinkedIn link has no UTM convention. | Post `https://secrecon.georgemridun.dev/?utm_source=linkedin&utm_medium=social&utm_campaign=launch`. |
| P1 | Privacy | site | Public visitors type a domain and a signatory name (personal information) and get a cookie. There is no privacy notice. Australian Privacy Principle 1 expects one. | Add `/privacy`: what is collected, why, the 7-day deletion, no third-party sharing (NVIDIA only for the lab self-test), and contact. |
| P2 | Performance | `app/layout.tsx` | Three Google Font families load as render-blocking external CSS. | Move to `next/font/google` (self-hosted, no layout shift, no third-party request). The CSP font allowance can then be removed. |
| P2 | Performance | `.next/static/chunks` | All production JS is about 255 KB gzipped (an upper bound; includes the login page). | Acceptable for an app. Measure LCP and INP after deploy. |
| P2 | Performance | `/` | Rendered on every request for the CSP nonce. | Fine at demo traffic; check TTFB after deploy. |
| P2 | AEO / GEO | `/llms.txt` | Absent. | Optional; evidence of impact is weak. |
| P2 | Content | GitHub | The repository is private, so there is no public entity page for `sameAs`. | When you choose, publish the repository or a project page and link it from LinkedIn. |
| NOT CHECKED | Performance | live URL | No deployment. | Run PageSpeed Insights on the live URL after deploy. |
| NOT CHECKED | Crawlability | live URL | HTTPS, www/apex redirects and trailing-slash policy. | Check after deploy (Caddy handles TLS). |
| NOT CHECKED | Search Console | live URL | Not deployed. | See "Needs you" in the action plan. |
| NOT CHECKED | On-page | LinkedIn | Preview card. | Run LinkedIn Post Inspector on the live URL before posting. |
| NOT CHECKED | AEO / GEO | AI engines | Brand mentions in ChatGPT, Perplexity, Claude and Google AI Mode. | Ask them after launch; expect none at first. |
