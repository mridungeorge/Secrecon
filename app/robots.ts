import type { MetadataRoute } from "next";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";

export default function robots(): MetadataRoute.Robots {
  return {
    // Search and AI crawlers are welcome on the public page. The API and the sign-in page are not content.
    rules: [{ userAgent: "*", allow: "/", disallow: ["/api/", "/login"] }],
    sitemap: `${SITE}/sitemap.xml`,
  };
}
