// Refresh the CISA KEV cache (data/intel/kev.json). EPSS is fetched per CVE on demand and cached.
import { mkdirSync, writeFileSync } from "node:fs";
const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { signal: AbortSignal.timeout(60000) });
if (!res.ok) { console.error("KEV feed HTTP", res.status); process.exit(1); }
const body = await res.json();
const ids = [...new Set((body.vulnerabilities ?? []).map((v) => v.cveID).filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id ?? "")))].sort();
if (ids.length < 100) { console.error("KEV feed looks wrong:", ids.length); process.exit(1); }
mkdirSync("data/intel", { recursive: true });
writeFileSync("data/intel/kev.json", JSON.stringify({ fetchedAt: new Date().toISOString(), version: body.catalogVersion ?? "", ids }));
console.log(`KEV: ${ids.length} exploited CVEs cached`);
