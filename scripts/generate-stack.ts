import fs from "node:fs";
import path from "node:path";

interface ToolNode {
  name: string;
  role: string;
  domain: string;
  fallback: string;
}

interface StageColumn {
  step: string;
  title: string;
  accent: string;
  badgeBg: string;
  badgeText: string;
  tools: ToolNode[];
}

interface RepoSummary {
  name: string;
  fork: boolean;
  archived: boolean;
  language: string | null;
}

const USERNAME = "heshansajitha";

const STAGES: StageColumn[] = [
  {
    step: "01",
    title: "Languages & UI",
    accent: "#14532d",
    badgeBg: "#dcfce7",
    badgeText: "#14532d",
    tools: [
      { name: "TypeScript", role: "App Logic", domain: "typescriptlang.org", fallback: "TS" },
      { name: "Next.js", role: "Full-Stack UI", domain: "nextjs.org", fallback: "NX" },
      { name: "Tailwind CSS", role: "Design System", domain: "tailwindcss.com", fallback: "TW" }
    ]
  },
  {
    step: "02",
    title: "Build & Manage",
    accent: "#16a34a",
    badgeBg: "#fef9c3",
    badgeText: "#14532d",
    tools: [
      { name: "Claude AI", role: "AI Build Engine", domain: "claude.ai", fallback: "AI" },
      { name: "GitHub", role: "Version & Tasks", domain: "github.com", fallback: "GH" },
      { name: "Drizzle ORM", role: "Data Schema", domain: "orm.drizzle.team", fallback: "DZ" }
    ]
  },
  {
    step: "03",
    title: "Middle Process",
    accent: "#eab308",
    badgeBg: "#dcfce7",
    badgeText: "#14532d",
    tools: [
      { name: "GitHub Actions", role: "CI Workflows", domain: "github.com", fallback: "CI" },
      { name: "Vite", role: "Fast Bundler", domain: "vitejs.dev", fallback: "VT" },
      { name: "Node.js", role: "Scraper Scripts", domain: "nodejs.org", fallback: "ND" }
    ]
  },
  {
    step: "04",
    title: "Deployment",
    accent: "#0f172a",
    badgeBg: "#0f172a",
    badgeText: "#facc15",
    tools: [
      { name: "Cloudflare", role: "Edge Pages", domain: "cloudflare.com", fallback: "CF" },
      { name: "Vercel", role: "App Hosting", domain: "vercel.com", fallback: "VC" },
      { name: "GH Pages", role: "Static Output", domain: "pages.github.com", fallback: "GP" }
    ]
  }
];

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

async function fetchFaviconDataUri(domain: string): Promise<string | null> {
  const url = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=128`;
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(4500),
      headers: { "User-Agent": "Mozilla/5.0" }
    });
    if (!res.ok) return null;
    const contentType = res.headers.get("content-type") || "image/png";
    if (!contentType.startsWith("image/")) return null;
    const buffer = Buffer.from(await res.arrayBuffer());
    if (buffer.byteLength < 80) return null;
    return `data:${contentType.split(";")[0]};base64,${buffer.toString("base64")}`;
  } catch {
    return null;
  }
}

async function fetchRepoLanguages(): Promise<{ label: string; count: number }[]> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "heshansajitha-stack-sync"
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  try {
    const res = await fetch(`https://api.github.com/users/${USERNAME}/repos?per_page=100&type=owner`, {
      signal: AbortSignal.timeout(5000),
      headers
    });
    if (!res.ok) return [];
    const repos = (await res.json()) as RepoSummary[];
    const counts = new Map<string, number>();
    for (const repo of repos) {
      if (repo.fork || repo.archived || repo.name.toLowerCase() === USERNAME.toLowerCase()) continue;
      if (!repo.language) continue;
      counts.set(repo.language, (counts.get(repo.language) || 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([label, count]) => ({ label, count }));
  } catch {
    return [];
  }
}

function renderSphere(
  id: string,
  cx: number,
  cy: number,
  dataUri: string | null,
  fallback: string
): string {
  const clipId = `clip-${id}`;
  const iconLayer = dataUri
    ? `<image href="${dataUri}" x="${cx - 11}" y="${cy - 11}" width="22" height="22" clip-path="url(#${clipId})" preserveAspectRatio="xMidYMid slice"/>`
    : `<text class="mono" x="${cx}" y="${cy + 4}" fill="#14532d" font-size="10.5" font-weight="800" text-anchor="middle">${escapeXml(fallback)}</text>`;

  return `<g>
    <defs>
      <clipPath id="${clipId}"><circle cx="${cx}" cy="${cy}" r="11"/></clipPath>
    </defs>
    <ellipse cx="${cx}" cy="${cy + 19}" rx="14" ry="3.8" fill="#0f172a" fill-opacity="0.16"/>
    <circle cx="${cx}" cy="${cy}" r="18" fill="url(#orb-shell)" stroke="#cbd5e1" stroke-width="0.9"/>
    <circle cx="${cx}" cy="${cy}" r="12.5" fill="#ffffff" fill-opacity="0.94"/>
    ${iconLayer}
    <ellipse cx="${cx - 5}" cy="${cy - 7.5}" rx="7.5" ry="4" transform="rotate(-26 ${cx - 5} ${cy - 7.5})" fill="url(#orb-glare)"/>
    <path d="M ${cx - 10} ${cy + 10} A 13.5 13.5 0 0 0 ${cx + 10} ${cy + 10}" fill="none" stroke="#ffffff" stroke-opacity="0.6" stroke-width="1.2" stroke-linecap="round"/>
  </g>`;
}

async function buildStackSvg(): Promise<void> {
  const [languages, iconEntries] = await Promise.all([
    fetchRepoLanguages(),
    Promise.all(
      STAGES.flatMap((stage, sIdx) =>
        stage.tools.map(async (tool, tIdx) => ({
          key: `${sIdx}-${tIdx}`,
          dataUri: await fetchFaviconDataUri(tool.domain)
        }))
      )
    )
  ]);

  const iconMap = new Map(iconEntries.map((entry) => [entry.key, entry.dataUri]));

  const langText =
    languages.length > 0
      ? languages.map((item) => `${item.label} (${item.count})`).join("  ·  ")
      : "TypeScript  ·  Next.js  ·  HTML / CSS";

  const cardsSvg = STAGES.map((stage, sIdx) => {
    const cardX = 28 + sIdx * 290;
    const cardY = 84;
    const rowsSvg = stage.tools
      .map((tool, tIdx) => {
        const rowY = 72 + tIdx * 64;
        const sphere = renderSphere(
          `${sIdx}-${tIdx}`,
          36,
          rowY + 18,
          iconMap.get(`${sIdx}-${tIdx}`) ?? null,
          tool.fallback
        );
        const divider =
          tIdx < stage.tools.length - 1
            ? `<line x1="16" y1="${rowY + 49}" x2="254" y2="${rowY + 49}" stroke="#e2e8f0" stroke-width="1"/>`
            : "";
        return `${sphere}
          <text class="sans" x="66" y="${rowY + 15}" fill="#0f172a" font-size="14.5" font-weight="700">${escapeXml(tool.name)}</text>
          <text class="mono" x="66" y="${rowY + 31}" fill="#64748b" font-size="10.5">${escapeXml(tool.role)}</text>
          ${divider}`;
      })
      .join("\n");

    const connector =
      sIdx < STAGES.length - 1
        ? `<path class="flow" d="M ${cardX + 270} 214 H ${cardX + 290}"/>`
        : "";

    return `${connector}
      <g transform="translate(${cardX},${cardY})">
        <rect width="270" height="262" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
        <rect x="0" y="0" width="270" height="52" rx="14" fill="#f8fafc"/>
        <rect x="0" y="38" width="270" height="14" fill="#f8fafc"/>
        <line x1="0" y1="52" x2="270" y2="52" stroke="#e2e8f0"/>
        <rect x="14" y="14" width="38" height="24" rx="6" fill="${stage.badgeBg}"/>
        <text class="mono" x="33" y="30" fill="${stage.badgeText}" font-size="11" font-weight="800" text-anchor="middle">${stage.step}</text>
        <text class="sans" x="62" y="31" fill="#0f172a" font-size="15.5" font-weight="800">${escapeXml(stage.title)}</text>
        <rect x="242" y="21" width="12" height="10" rx="3" fill="${stage.accent}"/>
        ${rowsSvg}
      </g>`;
  }).join("\n");

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="390" viewBox="0 0 1200 390" role="img" aria-label="System Architecture, Languages, Automation and Deployment">
  <defs>
    <radialGradient id="orb-shell" cx="35%" cy="30%" r="70%">
      <stop offset="0%" stop-color="#ffffff"/>
      <stop offset="55%" stop-color="#e2e8f0"/>
      <stop offset="100%" stop-color="#94a3b8"/>
    </radialGradient>
    <linearGradient id="orb-glare" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#ffffff" stop-opacity="0.95"/>
      <stop offset="100%" stop-color="#ffffff" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="bar-grad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#14532d"/>
      <stop offset="65%" stop-color="#16a34a"/>
      <stop offset="100%" stop-color="#facc15"/>
    </linearGradient>
  </defs>
  <style>
    .sans{font-family:Segoe UI,Helvetica,Arial,sans-serif}
    .mono{font-family:Consolas,Menlo,monospace}
    .flow{stroke:#16a34a;stroke-width:2.5;stroke-dasharray:5 5;fill:none;animation:fl 1.4s linear infinite}
    .pulse{animation:pu 2.5s ease-in-out infinite}
    @keyframes fl{to{stroke-dashoffset:-20}}
    @keyframes pu{0%,100%{opacity:1}50%{opacity:.25}}
    @media (prefers-reduced-motion:reduce){.flow,.pulse{animation:none}}
  </style>

  <rect width="1200" height="390" rx="18" fill="#f1f5f9"/>
  <rect x="1" y="1" width="1198" height="388" rx="17" fill="none" stroke="#cbd5e1" stroke-width="1.5"/>

  <polygon points="0,0 440,0 404,64 0,64" fill="#14532d"/>
  <polygon points="440,0 452,0 416,64 404,64" fill="#facc15"/>
  <circle class="pulse" cx="30" cy="32" r="5" fill="#22c55e"/>
  <text class="sans" x="48" y="38" fill="#ffffff" font-size="19" font-weight="800">HOW PROJECTS ARE BUILT &amp; SHIPPED</text>

  <text class="mono" x="1170" y="28" fill="#475569" font-size="10.5" font-weight="700" text-anchor="end">DETECTED REPO LANGUAGES</text>
  <text class="mono" x="1170" y="47" fill="#14532d" font-size="12" font-weight="800" text-anchor="end">${escapeXml(langText)}</text>

  ${cardsSvg}

  <rect x="28" y="362" width="1144" height="10" rx="5" fill="#e2e8f0"/>
  <rect x="28" y="362" width="1144" height="10" rx="5" fill="url(#bar-grad)"/>
</svg>`;

  const outDir = path.join(process.cwd(), "assets");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "stack.svg"), svg, "utf8");
}

buildStackSvg().catch((err) => {
  console.error(err);
  process.exit(1);
});
