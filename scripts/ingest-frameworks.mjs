/**
 * Build-time framework ingest. Pulls the official MITRE ATT&CK and ATLAS data
 * (GitHub-hosted), extracts the technique ID sets, and writes compact caches to
 * data/frameworks/. D3FEND comes from d3fend.mitre.org's technique API; the
 * OWASP lists are bundled. loadFrameworks() reads these caches at runtime — so no made-up
 * technique ID ever reaches a report, and no network call at request time.
 *
 * Run: node scripts/ingest-frameworks.mjs
 */
import { writeFileSync, mkdirSync } from "node:fs";
import YAML from "yaml";

const OUT = "data/frameworks";
mkdirSync(OUT, { recursive: true });

async function fetchText(url, ms = 120000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(url, { signal: ac.signal });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return await r.text();
  } finally {
    clearTimeout(t);
  }
}


/** Latest release tag of a GitHub repo, so the data and its version label come from the same release. */
async function latestTag(repo) {
  return JSON.parse(await fetchText(`https://api.github.com/repos/${repo}/releases/latest`, 30000)).tag_name;
}

async function ingestAttack() {
  try {
    const tag = await latestTag("mitre/cti"); // e.g. "ATT&CK-v20.1"
    const url = `https://raw.githubusercontent.com/mitre/cti/${encodeURIComponent(tag)}/enterprise-attack/enterprise-attack.json`;
    const bundle = JSON.parse(await fetchText(url));
    // Only real, current techniques: attack-pattern objects that are neither revoked nor deprecated.
    // (A text scan for "T1234" would also pick up ids quoted in descriptions and retired techniques.)
    const ids = [...new Set(bundle.objects
      .filter((o) => o.type === "attack-pattern" && !o.revoked && !o.x_mitre_deprecated)
      .flatMap((o) => (o.external_references ?? []).filter((r) => r.source_name === "mitre-attack").map((r) => r.external_id)))].sort();
    if (ids.length < 500) throw new Error(`only ${ids.length} techniques parsed`);
    const version = tag.replace(/^ATT&CK-/, "");
    writeFileSync(`${OUT}/attack.json`, JSON.stringify({ version, source: url, ids }, null, 0));
    console.log(`ATT&CK ${version}: ${ids.length} current technique ids cached`);
  } catch (e) {
    console.log(`ATT&CK fetch failed (${e.message}) — writing curated fallback`);
    const ids = ["T1040","T1059","T1059.001","T1078","T1098","T1110","T1136","T1190","T1203","T1485","T1539","T1552","T1552.001","T1566","T1589","T1589.001","T1592.002"];
    writeFileSync(`${OUT}/attack.json`, JSON.stringify({ version: "unknown (curated fallback)", source: "curated-fallback", ids }, null, 0));
  }
}
async function ingestAtlas() {
  try {
    const tag = await latestTag("mitre-atlas/atlas-data"); // e.g. "v2026.11"
    const url = `https://raw.githubusercontent.com/mitre-atlas/atlas-data/${encodeURIComponent(tag)}/dist/ATLAS.yaml`;
    const data = YAML.parse(await fetchText(url));
    const ids = [...new Set((data.matrices ?? []).flatMap((m) => (m.techniques ?? []).map((t) => t.id)))].filter((i) => /^AML\.T\d{4}(\.\d{3})?$/.test(i)).sort();
    if (ids.length < 50) throw new Error(`only ${ids.length} techniques parsed`);
    writeFileSync(`${OUT}/atlas.json`, JSON.stringify({ version: tag, dataVersion: data.version, source: url, ids }, null, 0));
    console.log(`ATLAS ${tag} (data ${data.version}): ${ids.length} technique ids cached`);
  } catch (e) {
    console.log(`ATLAS fetch failed (${e.message}) — writing curated fallback`);
    const ids = ["AML.T0051","AML.T0051.001","AML.T0053","AML.T0057"];
    writeFileSync(`${OUT}/atlas.json`, JSON.stringify({ version: "unknown (curated fallback)", source: "curated-fallback", ids }, null, 0));
  }
}
async function ingestD3fend() {
  // The official D3FEND technique catalogue (JSON-LD) from d3fend.mitre.org.
  const url = "https://d3fend.mitre.org/api/technique/all.json";
  try {
    const graph = JSON.parse(await fetchText(url))["@graph"] ?? [];
    const labels = {};
    for (const n of graph) {
      const id = n["d3f:d3fend-id"];
      if (typeof id === "string" && /^D3-[A-Z0-9]+$/.test(id)) labels[id] = String(n["rdfs:label"] ?? "").slice(0, 80);
    }
    const ids = Object.keys(labels).sort();
    if (ids.length < 50) throw new Error(`only ${ids.length} techniques parsed`);
    const version = JSON.parse(await fetchText("https://d3fend.mitre.org/api/version.json", 30000)).version;
    writeFileSync(`${OUT}/d3fend.json`, JSON.stringify({ version, source: url, ids, labels }, null, 0));
    console.log(`D3FEND: ${ids.length} technique ids cached`);
  } catch (e) {
    console.log(`D3FEND fetch failed (${e.message}) — writing curated fallback`);
    const ids = ["D3-ACH","D3-MFA","D3-UA","D3-RTA","D3-ITF","D3-OTF","D3-MH","D3-SU","D3-CH","D3-NTA","D3-FEMC","D3-ST","D3-PH"];
    writeFileSync(`${OUT}/d3fend.json`, JSON.stringify({ version: "unknown (curated fallback)", source: "curated-fallback", ids, labels: {} }, null, 0));
  }
}
async function ingestIsm() {
  // ASD's official ISM in OSCAL: the three Essential Eight maturity baselines.
  // Each control records the LOWEST maturity level that requires it.
  const base = "https://raw.githubusercontent.com/AustralianCyberSecurityCentre/ism-oscal/main";
  try {
    const controls = {};
    let version = "";
    for (const level of [3, 2, 1]) { // descending, so the lowest level wins
      const cat = JSON.parse(await fetchText(`${base}/ISM_E8_ML${level}-baseline-resolved-profile_catalog.json`)).catalog;
      version = cat.metadata?.version ?? version;
      const walk = (g, topic) => {
        for (const c of g.controls ?? []) {
          const statement = (c.parts ?? []).filter((p) => p.name === "statement").map((p) => p.prose).join(" ");
          controls[c.id.toUpperCase()] = { topic, statement, level };
        }
        for (const s of g.groups ?? []) walk(s, s.title ?? topic);
      };
      walk(cat, "");
    }
    const ids = Object.keys(controls).sort();
    if (ids.length < 50) throw new Error(`only ${ids.length} controls parsed`);
    writeFileSync(`${OUT}/ism-e8.json`, JSON.stringify({ version, source: base, ids, controls }, null, 0));
    console.log(`ISM (Essential Eight baselines ${version}): ${ids.length} controls cached`);
  } catch (e) {
    console.log(`ISM fetch failed (${e.message}): ISM ids will not be attached until ingest succeeds`);
    writeFileSync(`${OUT}/ism-e8.json`, JSON.stringify({ version: "unavailable", source: "none", ids: ["ISM-UNAVAILABLE"], controls: {} }, null, 0));
  }
}
function bundleStatic() {
  // OWASP Top 10 for Agentic Applications and the four NIST AI RMF functions.
  const agentic = ["ASI01","ASI02","ASI03","ASI04","ASI05","ASI06","ASI07","ASI08","ASI09","ASI10"];
  writeFileSync(`${OUT}/owasp-agentic.json`, JSON.stringify({ version: "2026", source: "owasp", ids: agentic }, null, 0));
  writeFileSync(`${OUT}/nist-ai-rmf.json`, JSON.stringify({ version: "1.0", source: "nist", ids: ["GOVERN","MAP","MEASURE","MANAGE"] }, null, 0));
  const owaspLlm = ["LLM01","LLM02","LLM03","LLM04","LLM05","LLM06","LLM07","LLM08","LLM09","LLM10"];
  writeFileSync(`${OUT}/owasp-llm.json`, JSON.stringify({ version: "2025", source: "owasp", ids: owaspLlm }, null, 0));
  const owaspWeb = ["A01","A02","A03","A04","A05","A06","A07","A08","A09","A10"];
  writeFileSync(`${OUT}/owasp-web.json`, JSON.stringify({ version: "2021", source: "owasp", ids: owaspWeb }, null, 0));
  console.log(`OWASP-LLM: ${owaspLlm.length} · OWASP-Web: ${owaspWeb.length} cached`);
}

await Promise.all([ingestAttack(), ingestAtlas(), ingestD3fend(), ingestIsm()]);
bundleStatic();
console.log("ingest complete →", OUT);
