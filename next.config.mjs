import { readFileSync } from "node:fs";

const { version } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // One source for the version shown in the console: package.json (only the version string is exposed).
  env: { NEXT_PUBLIC_APP_VERSION: version },
  // Keep the dev badge clear of the sidebar footer.
  devIndicators: { position: "bottom-right" },
  poweredByHeader: false, // don't disclose the framework
  // The core engine uses Node built-ins (fs, http, crypto) and runs only in
  // API routes pinned to the Node runtime, so it never enters the client bundle.
  async headers() {
    // Static hardening headers for every response. The Content-Security-Policy
    // carries a per-request nonce, so it is set in proxy.ts instead.
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
          { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
        ],
      },
    ];
  },
};
export default nextConfig;
