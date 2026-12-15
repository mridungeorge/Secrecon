import type { MetadataRoute } from "next";

const SITE = process.env.SECRECON_PUBLIC_URL?.trim() || "https://secrecon.georgemridun.dev";

export default function sitemap(): MetadataRoute.Sitemap {
  return [{ url: `${SITE}/`, changeFrequency: "weekly", priority: 1 }];
}
