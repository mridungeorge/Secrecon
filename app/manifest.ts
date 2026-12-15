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
