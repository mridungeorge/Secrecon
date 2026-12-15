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
