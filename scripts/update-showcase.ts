import { lookup } from "node:dns";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { parse, type DefaultTreeAdapterTypes } from "parse5";
import sharp from "sharp";
const OWNER = "heshansajitha";
const TOPIC = "showcase";
const EMAIL = "shane.dev.official.saji7@gmail.com";
const DRIVE_URL = "https://drive.google.com/drive/folders/1Er6O_KOCb1OZzLU_vhNrX2XxIZ4GcJ5l?usp=drive_link";
const TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 1_500_000;
const MAX_OG_BYTES = 5_000_000;
const MAX_ICON_BYTES = 1_000_000;
const USER_AGENT = `Mozilla/5.0 (compatible; ${OWNER}-showcase/1.0; +https://github.com/${OWNER})`;
const FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif";
const MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
export interface Repo {
  name: string;
  description: string | null;
  html_url: string;
  homepage: string | null;
  topics?: string[];
  language: string | null;
  pushed_at: string;
  archived: boolean;
  private?: boolean;
  fork?: boolean;
}
interface PageMeta {
  title?: string;
  description?: string;
  image?: string;
  icons: string[];
}
interface Download {
  body: Buffer;
  type: string;
  url: URL;
}
interface Entry {
  title: string;
  description: string;
  target: string;
  repoUrl: string;
  isLive: boolean;
  og: string;
  icon: string;
  link: string;
  label: string;
}
interface StackTool {
  name: string;
  role: string;
  domain: string;
  fallback: string;
}
interface StackStage {
  step: string;
  title: string;
  badgeBg: string;
  badgeFg: string;
  accent: string;
  tools: StackTool[];
}
const STACK_STAGES: StackStage[] = [
  {
    step: "01",
    title: "Languages & UI",
    badgeBg: "#dcfce7",
    badgeFg: "#14532d",
    accent: "#14532d",
    tools: [
      { name: "TypeScript", role: "App Logic", domain: "typescriptlang.org", fallback: "TS" },
      { name: "Next.js", role: "Full-Stack UI", domain: "nextjs.org", fallback: "NX" },
      { name: "Tailwind CSS", role: "Design System", domain: "tailwindcss.com", fallback: "TW" },
    ],
  },
  {
    step: "02",
    title: "Build & Manage",
    badgeBg: "#fef9c3",
    badgeFg: "#14532d",
    accent: "#16a34a",
    tools: [
      { name: "Claude AI", role: "AI Build Engine", domain: "claude.ai", fallback: "AI" },
      { name: "GitHub", role: "Source & Issues", domain: "github.com", fallback: "GH" },
      { name: "Drizzle ORM", role: "Data Schema", domain: "orm.drizzle.team", fallback: "DZ" },
    ],
  },
  {
    step: "03",
    title: "Middle Process",
    badgeBg: "#dcfce7",
    badgeFg: "#14532d",
    accent: "#eab308",
    tools: [
      { name: "GH Actions", role: "Auto Workflows", domain: "github.com", fallback: "CI" },
      { name: "Vite", role: "Fast Bundler", domain: "vitejs.dev", fallback: "VT" },
      { name: "Node.js", role: "Sync & Scrapers", domain: "nodejs.org", fallback: "ND" },
    ],
  },
  {
    step: "04",
    title: "Deployment",
    badgeBg: "#0f172a",
    badgeFg: "#facc15",
    accent: "#0f172a",
    tools: [
      { name: "Cloudflare", role: "Edge Pages", domain: "cloudflare.com", fallback: "CF" },
      { name: "Vercel", role: "App Hosting", domain: "vercel.com", fallback: "VC" },
      { name: "GH Pages", role: "Static Out", domain: "pages.github.com", fallback: "GP" },
    ],
  },
];
const blocked = new BlockList();
for (const [address, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  blocked.addSubnet(address, prefix, "ipv4");
}
for (const [address, prefix] of [
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["3fff::", 20],
] as const) {
  blocked.addSubnet(address, prefix, "ipv6");
}
const globalUnicast = new BlockList();
globalUnicast.addSubnet("2000::", 3, "ipv6");
function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  if (family === 6) return globalUnicast.check(address, "ipv6") && !blocked.check(address, "ipv6");
  return false;
}
export function toPublicUrl(value: string, base?: URL): URL | null {
  try {
    const url = new URL(value, base);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.username || url.password) return null;
    const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
    if (isIP(host)) return isPublicAddress(host) ? url : null;
    if (!host.includes(".") || /\.(localhost|local|internal|lan|home|arpa)$/.test(host)) return null;
    return url;
  } catch {
    return null;
  }
}
const guardedLookup: LookupFunction = (hostname, options, callback) => {
  lookup(hostname, { all: true }, (error, addresses) => {
    if (error) return callback(error, "", 4);
    if (!addresses.length || !addresses.every((entry) => isPublicAddress(entry.address))) {
      return callback(new Error(`Blocked non-public address for ${hostname}`), "", 4);
    }
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
};
function open(url: URL, signal: AbortSignal): Promise<IncomingMessage> {
  const send = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const req = send(
      url,
      {
        agent: false,
        lookup: guardedLookup,
        signal,
        headers: {
          "user-agent": USER_AGENT,
          accept: "text/html,application/xhtml+xml,image/*,*/*;q=0.8",
          "accept-encoding": "identity",
        },
      },
      resolve,
    );
    req.on("error", reject);
    req.end();
  });
}
function readBody(response: IncomingMessage, maxBytes: number, truncate: boolean): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    response.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      size += chunk.length;
      if (size <= maxBytes) return;
      if (truncate) resolve(Buffer.concat(chunks).subarray(0, maxBytes));
      else reject(new Error("Response too large"));
      response.destroy();
    });
    response.on("end", () => resolve(Buffer.concat(chunks)));
    response.on("error", reject);
  });
}
function decompress(body: Buffer, encoding: string | undefined): Buffer {
  const options = { maxOutputLength: MAX_OG_BYTES };
  if (encoding === "gzip") return gunzipSync(body, options);
  if (encoding === "deflate") return inflateSync(body, options);
  if (encoding === "br") return brotliDecompressSync(body, options);
  return body;
}
async function download(start: URL, maxBytes: number, truncate = false): Promise<Download | null> {
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  let url: URL | null = start;
  try {
    for (let hop = 0; url && hop <= MAX_REDIRECTS; hop++) {
      const response: IncomingMessage = await open(url, signal);
      const status = response.statusCode ?? 0;
      if (status >= 300 && status < 400 && response.headers.location) {
        response.destroy();
        url = toPublicUrl(response.headers.location, url);
        continue;
      }
      if (status < 200 || status >= 300) {
        response.destroy();
        return null;
      }
      const raw = await readBody(response, maxBytes, truncate);
      return {
        body: decompress(raw, response.headers["content-encoding"]),
        type: (response.headers["content-type"] ?? "").toLowerCase(),
        url,
      };
    }
    return null;
  } catch (error) {
    console.warn(`  fetch failed for ${start.host}: ${(error as Error).message}`);
    return null;
  }
}
function decodeText({ body, type }: Download): string {
  const charset =
    /charset=["']?([\w-]+)/i.exec(type)?.[1] ??
    /<meta[^>]+charset=["']?([\w-]+)/i.exec(body.subarray(0, 4096).toString("latin1"))?.[1] ??
    "utf-8";
  try {
    return new TextDecoder(charset).decode(body);
  } catch {
    return new TextDecoder().decode(body);
  }
}
function clean(value: string | undefined | null, max: number): string {
  const text = (value ?? "")
    .toWellFormed()
    .replace(/[\u0000-\u001f\u007f-\u009f\ufffe\uffff]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const chars = Array.from(text);
  if (chars.length <= max) return text;
  return `${chars.slice(0, max - 1).join("").trimEnd()}…`;
}
function parsePage(html: string, pageUrl: URL): PageMeta {
  const meta = new Map<string, string>();
  const icons: { href: string; score: number }[] = [];
  let title = "";
  const stack: DefaultTreeAdapterTypes.Node[] = [parse(html)];
  while (stack.length) {
    const node = stack.pop()!;
    if ("tagName" in node) {
      const attr = (name: string) => node.attrs.find((item) => item.name === name)?.value;
      if (node.tagName === "svg") continue;
      if (node.tagName === "meta") {
        const key = (attr("property") ?? attr("name") ?? "").toLowerCase();
        const content = attr("content")?.trim();
        if (key && content && !meta.has(key)) meta.set(key, content);
      }
      if (node.tagName === "title" && !title) {
        title = node.childNodes.map((child) => ("value" in child ? child.value : "")).join("");
      }
      if (node.tagName === "link") {
        const rel = (attr("rel") ?? "").toLowerCase().split(/\s+/);
        const href = attr("href")?.trim();
        if (href && (rel.includes("icon") || rel.includes("apple-touch-icon"))) {
          const size = parseInt(attr("sizes") ?? "", 10) || (rel.includes("apple-touch-icon") ? 180 : 32);
          const isSvg = /svg/i.test(attr("type") ?? "") || /\.svg(\?|$)/i.test(href);
          icons.push({ href, score: isSvg ? 1000 : size });
        }
      }
    }
    if ("childNodes" in node) {
      for (let i = node.childNodes.length - 1; i >= 0; i--) stack.push(node.childNodes[i]);
    }
  }
  const resolve = (href: string) => (href.startsWith("data:") ? href : toPublicUrl(href, pageUrl)?.href);
  const image = meta.get("og:image") ?? meta.get("twitter:image") ?? meta.get("twitter:image:src");
  return {
    title: meta.get("og:title") ?? title,
    description: meta.get("description") ?? meta.get("og:description"),
    image: image ? resolve(image) : undefined,
    icons: icons
      .sort((a, b) => b.score - a.score)
      .map((icon) => resolve(icon.href))
      .filter((href): href is string => Boolean(href)),
  };
}
async function fetchAsset(source: string, maxBytes: number): Promise<{ body: Buffer; type: string } | null> {
  if (source.startsWith("data:")) {
    const match = /^data:([^;,]*)((?:;[^;,]*)*),(.*)$/s.exec(source);
    if (!match || source.length > maxBytes * 2) return null;
    try {
      const body = match[2].includes(";base64")
        ? Buffer.from(match[3], "base64")
        : Buffer.from(decodeURIComponent(match[3]));
      return { body, type: match[1].toLowerCase() };
    } catch {
      return null;
    }
  }
  const url = toPublicUrl(source);
  return url ? download(url, maxBytes) : null;
}
async function saveOgImage(source: string, outDir: string, name: string): Promise<string | null> {
  const asset = await fetchAsset(source, MAX_OG_BYTES);
  if (!asset || !asset.type.startsWith("image/")) return null;
  try {
    const { format, width = 0 } = await sharp(asset.body).metadata();
    if (width < 200) return null;
    const passthrough: Record<string, string> = { jpeg: "jpg", png: "png", gif: "gif", webp: "webp" };
    const extension = passthrough[format ?? ""] ?? "png";
    const body = passthrough[format ?? ""] ? asset.body : await sharp(asset.body).png().toBuffer();
    if (body.length > MAX_OG_BYTES) return null;
    const file = `${name}-og.${extension}`;
    await writeFile(path.join(outDir, file), body);
    return file;
  } catch {
    return null;
  }
}
async function faviconDataUri(candidates: string[]): Promise<string | null> {
  for (const source of candidates) {
    const asset = await fetchAsset(source, MAX_ICON_BYTES);
    if (!asset?.body.length) continue;
    const isIco = asset.body.length > 4 && asset.body.readUInt32LE(0) === 0x00010000;
    if (isIco) {
      if (asset.body.length > 200_000) continue;
      return `data:image/x-icon;base64,${asset.body.toString("base64")}`;
    }
    try {
      const png = await sharp(asset.body)
        .resize(96, 96, { fit: "contain", background: { r: 0, g: 0, b: 0, alpha: 0 } })
        .png()
        .toBuffer();
      return `data:image/png;base64,${png.toString("base64")}`;
    } catch {
      continue;
    }
  }
  return null;
}
export function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
function charWidth(char: string): number {
  if (/[ilI.,:;'|!]/.test(char)) return 0.32;
  if (/[fjrt()[\]\-/ ]/.test(char)) return 0.42;
  if (/[mwMW@%]/.test(char)) return 0.95;
  if (/[\u2e80-\u9fff\uac00-\ud7af\uff00-\uff60\u{1f300}-\u{1faff}]/u.test(char)) return 1.05;
  if (/[A-Z]/.test(char)) return 0.73;
  return 0.62;
}
function measure(text: string, size: number): number {
  return Array.from(text).reduce((total, char) => total + charWidth(char), 0) * size;
}
function wrap(text: string, size: number, maxWidth: number, maxLines: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(" ").filter(Boolean)) {
    const candidate = line ? `${line} ${word}` : word;
    if (measure(candidate, size) <= maxWidth) {
      line = candidate;
      continue;
    }
    if (line) lines.push(line);
    line = "";
    for (const char of Array.from(word)) {
      if (measure(line + char, size) > maxWidth) {
        lines.push(line);
        line = "";
      }
      line += char;
    }
  }
  if (line) lines.push(line);
  if (lines.length <= maxLines) return lines;
  const kept = lines.slice(0, maxLines);
  let last = Array.from(kept[maxLines - 1]);
  while (last.length && measure(`${last.join("")}…`, size) > maxWidth) last = last.slice(0, -1);
  kept[maxLines - 1] = `${last.join("").trimEnd()}…`;
  return kept;
}
export function ogCard(repo: Repo, title: string, description: string): string {
  const titleSize = measure(title, 70) > 1180 ? 54 : 70;
  const titleLines = wrap(title, titleSize, 590, 3);
  const titleTop = 214;
  const titleStep = titleSize * 1.12;
  const descriptionTop = titleTop + (titleLines.length - 1) * titleStep + 64;
  const descriptionLines = wrap(description, 27, 590, titleLines.length > 2 ? 3 : 4);
  const category = clean(repo.language ?? "Web project", 24).toUpperCase();
  const pillWidth = Math.ceil(measure(category, 22)) + 48;
  const footer = wrap(`github.com/${OWNER}/${repo.name}`, 22, 535, 1)[0];
  const lines = (items: string[], top: number, step: number) =>
    items.map((item, i) => `<tspan x="72" y="${Math.round(top + i * step)}">${escapeXml(item)}</tspan>`).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630" font-family="${FONT}">
<defs><pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse" patternTransform="rotate(32)"><path d="M0 0V30" stroke="#e2e8f0" stroke-width="1.5"/></pattern></defs>
<rect width="1200" height="630" fill="#f8fafc"/>
<rect width="820" height="630" fill="url(#grid)" opacity="0.6"/>
<polygon points="786,0 806,0 686,630 666,630" fill="#22c55e"/>
<polygon points="820,0 1200,0 1200,630 700,630" fill="#14532d"/>
<polygon points="802,0 824,0 704,630 682,630" fill="#facc15"/>
<polygon points="1010,0 1200,0 1200,220" fill="#166534"/>
<g transform="translate(842 150)">
<rect x="14" y="16" width="290" height="330" fill="#052e16" opacity="0.35"/>
<rect width="290" height="330" fill="#ffffff"/>
<rect width="290" height="46" fill="#f1f5f9"/>
<circle cx="26" cy="23" r="9" fill="#16a34a"/>
<rect x="44" y="18" width="80" height="10" fill="#475569"/>
<rect x="214" y="18" width="54" height="10" fill="#cbd5e1"/>
<rect x="20" y="66" width="250" height="100" fill="#dcfce7"/>
<polygon points="20,166 110,100 180,166" fill="#16a34a"/>
<polygon points="110,166 196,116 270,166" fill="#166534"/>
<circle cx="236" cy="94" r="15" fill="#facc15"/>
<rect x="20" y="186" width="178" height="16" fill="#0f172a"/>
<path d="M20 224h250M20 244h226M20 264h164" stroke="#cbd5e1" stroke-width="9"/>
<rect x="20" y="286" width="108" height="28" fill="#14532d"/>
<rect x="140" y="286" width="80" height="28" fill="none" stroke="#cbd5e1" stroke-width="3"/>
</g>
<circle cx="1110" cy="510" r="50" fill="#facc15"/>
<path d="M1092 528L1126 494M1100 494H1126V520" fill="none" stroke="#14532d" stroke-width="7"/>
<rect x="72" y="74" width="${pillWidth}" height="46" rx="23" fill="#facc15"/>
<text x="${72 + pillWidth / 2}" y="105" text-anchor="middle" font-size="22" font-weight="800" fill="#0f172a">${escapeXml(category)}</text>
<text font-size="${titleSize}" font-weight="800" fill="#0f172a">${lines(titleLines, titleTop, titleStep)}</text>
<text font-size="27" fill="#475569">${lines(descriptionLines, descriptionTop, 40)}</text>
<rect x="72" y="554" width="64" height="7" fill="#16a34a"/>
<text x="72" y="594" font-size="22" font-weight="700" fill="#14532d">${escapeXml(footer)}</text>
</svg>
`;
}
export function sphereIcon(name: string, dataUri: string | null): string {
  const initial = (name.match(/[\p{L}\p{N}]/u)?.[0] ?? "#").toUpperCase();
  const center = dataUri
    ? `<circle cx="40" cy="37" r="20" fill="#ffffff"/>
<image href="${dataUri}" x="25" y="22" width="30" height="30" preserveAspectRatio="xMidYMid meet" clip-path="url(#clip)"/>`
    : `<text x="40" y="47" text-anchor="middle" font-family="${FONT}" font-size="30" font-weight="900" fill="#14532d">${escapeXml(initial)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" width="80" height="80">
<defs>
<radialGradient id="body" cx="0.36" cy="0.3" r="0.74">
<stop offset="0" stop-color="#ffffff"/>
<stop offset="0.38" stop-color="#ecfdf5"/>
<stop offset="0.66" stop-color="#a7f3d0"/>
<stop offset="0.86" stop-color="#34d399"/>
<stop offset="1" stop-color="#14532d"/>
</radialGradient>
<radialGradient id="shadow">
<stop offset="0" stop-color="#0f172a" stop-opacity="0.35"/>
<stop offset="1" stop-color="#0f172a" stop-opacity="0"/>
</radialGradient>
<linearGradient id="gloss" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#ffffff" stop-opacity="0.95"/>
<stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
</linearGradient>
<clipPath id="clip"><circle cx="40" cy="37" r="17"/></clipPath>
</defs>
<ellipse cx="40" cy="73" rx="27" ry="6" fill="url(#shadow)"/>
<circle cx="40" cy="37" r="34" fill="url(#body)"/>
<circle cx="40" cy="37" r="33.25" fill="none" stroke="#14532d" stroke-opacity="0.35" stroke-width="1.5"/>
${center}
<ellipse cx="30" cy="18" rx="17" ry="9" transform="rotate(-32 30 18)" fill="url(#gloss)"/>
<path d="M19 57Q40 73 61 57Q40 66 19 57Z" fill="#ffffff" opacity="0.7"/>
</svg>
`;
}
export function linkPill(label: string, isLive: boolean): string {
  const text = clean(label, 52);
  const textWidth = Math.ceil(measure(text, 13));
  const width = textWidth + 46;
  const background = isLive ? "#14532d" : "#facc15";
  const foreground = isLive ? "#ffffff" : "#0f172a";
  const arrow = textWidth + 22;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} 28" width="${width}" height="28" role="img" aria-label="${escapeXml(text)}">
<rect width="${width}" height="28" rx="14" fill="${background}"/>
<text x="14" y="18.5" font-family="${FONT}" font-size="13" font-weight="700" fill="${foreground}" textLength="${textWidth}" lengthAdjust="spacingAndGlyphs">${escapeXml(text)}</text>
<path d="M${arrow} 18l9-9M${arrow + 2} 9h7v7" fill="none" stroke="${foreground}" stroke-width="1.8"/>
</svg>
`;
}
function whatIBuildSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="250" viewBox="0 0 1200 250" role="img" aria-label="What Sajitha Heshan Builds">
  <style>
    .sans{font-family:${FONT}}
    .mono{font-family:${MONO}}
    .dot{animation:p 2.8s ease-in-out infinite}
    @keyframes p{0%,100%{opacity:1}50%{opacity:.3}}
    @media (prefers-reduced-motion:reduce){.dot{animation:none}}
  </style>
  <rect width="1200" height="250" rx="16" fill="#f1f5f9"/>
  <rect x="1" y="1" width="1198" height="248" rx="15" fill="none" stroke="#e2e8f0" stroke-width="1.5"/>
  <g transform="translate(24,24)">
    <rect width="270" height="202" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
    <polygon points="195,0 270,0 270,54 220,54" fill="#14532d"/>
    <text class="mono" x="242" y="32" fill="#facc15" font-size="13" font-weight="700" text-anchor="middle">01</text>
    <rect x="20" y="22" width="38" height="38" rx="9" fill="#dcfce7"/>
    <rect x="29" y="31" width="20" height="14" rx="2" fill="none" stroke="#14532d" stroke-width="2"/>
    <line x1="29" y1="36" x2="49" y2="36" stroke="#14532d" stroke-width="2"/>
    <text class="sans" x="20" y="92" fill="#0f172a" font-size="19" font-weight="800">Web Platforms</text>
    <text class="sans" x="20" y="120" fill="#475569" font-size="13.5">Functional online systems,</text>
    <text class="sans" x="20" y="140" fill="#475569" font-size="13.5">dashboards and side-income</text>
    <text class="sans" x="20" y="160" fill="#475569" font-size="13.5">products built from scratch.</text>
    <rect x="20" y="176" width="66" height="6" rx="3" fill="#facc15"/>
  </g>
  <g transform="translate(318,24)">
    <rect width="270" height="202" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
    <polygon points="195,0 270,0 270,54 220,54" fill="#14532d"/>
    <text class="mono" x="242" y="32" fill="#facc15" font-size="13" font-weight="700" text-anchor="middle">02</text>
    <rect x="20" y="22" width="38" height="38" rx="9" fill="#fef9c3"/>
    <circle cx="39" cy="41" r="8" fill="none" stroke="#14532d" stroke-width="2"/>
    <circle class="dot" cx="39" cy="41" r="3" fill="#16a34a"/>
    <text class="sans" x="20" y="92" fill="#0f172a" font-size="19" font-weight="800">AI Web Apps</text>
    <text class="sans" x="20" y="120" fill="#475569" font-size="13.5">Practical AI tools, API</text>
    <text class="sans" x="20" y="140" fill="#475569" font-size="13.5">wrappers and automated</text>
    <text class="sans" x="20" y="160" fill="#475569" font-size="13.5">content workflows.</text>
    <rect x="20" y="176" width="66" height="6" rx="3" fill="#16a34a"/>
  </g>
  <g transform="translate(612,24)">
    <rect width="270" height="202" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
    <polygon points="195,0 270,0 270,54 220,54" fill="#14532d"/>
    <text class="mono" x="242" y="32" fill="#facc15" font-size="13" font-weight="700" text-anchor="middle">03</text>
    <rect x="20" y="22" width="38" height="38" rx="9" fill="#dcfce7"/>
    <line x1="28" y1="34" x2="50" y2="34" stroke="#14532d" stroke-width="2.2"/>
    <line x1="28" y1="41" x2="46" y2="41" stroke="#14532d" stroke-width="2.2"/>
    <line x1="28" y1="48" x2="40" y2="48" stroke="#16a34a" stroke-width="2.2"/>
    <text class="sans" x="20" y="92" fill="#0f172a" font-size="19" font-weight="800">Blogs &amp; Content</text>
    <text class="sans" x="20" y="120" fill="#475569" font-size="13.5">Fast static blogs with</text>
    <text class="sans" x="20" y="140" fill="#475569" font-size="13.5">Markdown pipelines, SEO,</text>
    <text class="sans" x="20" y="160" fill="#475569" font-size="13.5">RSS feeds and sitemaps.</text>
    <rect x="20" y="176" width="66" height="6" rx="3" fill="#facc15"/>
  </g>
  <g transform="translate(906,24)">
    <rect width="270" height="202" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
    <polygon points="195,0 270,0 270,54 220,54" fill="#14532d"/>
    <text class="mono" x="242" y="32" fill="#facc15" font-size="13" font-weight="700" text-anchor="middle">04</text>
    <rect x="20" y="22" width="38" height="38" rx="9" fill="#fef9c3"/>
    <rect x="28" y="31" width="9" height="20" rx="2" fill="#14532d"/>
    <rect x="41" y="31" width="9" height="9" rx="2" fill="#16a34a"/>
    <rect x="41" y="42" width="9" height="9" rx="2" fill="#eab308"/>
    <text class="sans" x="20" y="92" fill="#0f172a" font-size="19" font-weight="800">UI Templates</text>
    <text class="sans" x="20" y="120" fill="#475569" font-size="13.5">Reusable Next.js and Vite</text>
    <text class="sans" x="20" y="140" fill="#475569" font-size="13.5">templates with config-based</text>
    <text class="sans" x="20" y="160" fill="#475569" font-size="13.5">themes and static exports.</text>
    <rect x="20" y="176" width="66" height="6" rx="3" fill="#16a34a"/>
  </g>
</svg>
`;
}
function workflowFlowSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="540" viewBox="0 0 1200 540" role="img" aria-label="How Projects Go From Idea to Live">
  <defs>
    <radialGradient id="wf-orb" cx="0.35" cy="0.28" r="0.72">
      <stop offset="0" stop-color="#ffffff"/>
      <stop offset="0.35" stop-color="#dcfce7"/>
      <stop offset="0.72" stop-color="#22c55e"/>
      <stop offset="1" stop-color="#14532d"/>
    </radialGradient>
    <radialGradient id="wf-orb-gold" cx="0.35" cy="0.28" r="0.72">
      <stop offset="0" stop-color="#ffffff"/>
      <stop offset="0.35" stop-color="#fef9c3"/>
      <stop offset="0.72" stop-color="#facc15"/>
      <stop offset="1" stop-color="#a16207"/>
    </radialGradient>
    <radialGradient id="wf-shadow">
      <stop offset="0" stop-color="#0f172a" stop-opacity="0.28"/>
      <stop offset="1" stop-color="#0f172a" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="wf-gloss" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#ffffff" stop-opacity="0.9"/>
      <stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="wf-spine" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#14532d"/>
      <stop offset="0.5" stop-color="#16a34a"/>
      <stop offset="1" stop-color="#eab308"/>
    </linearGradient>
  </defs>
  <style>
    .sans{font-family:${FONT}}
    .mono{font-family:${MONO}}
    .downflow{stroke:url(#wf-spine);stroke-width:3.5;stroke-dasharray:8 7;fill:none;animation:wfd 1.8s linear infinite}
    .wfdot{animation:wfp 2.6s ease-in-out infinite}
    @keyframes wfd{to{stroke-dashoffset:-30}}
    @keyframes wfp{0%,100%{opacity:1}50%{opacity:.28}}
    @media (prefers-reduced-motion:reduce){.downflow,.wfdot{animation:none}}
  </style>

  <line x1="112" y1="68" x2="112" y2="472" stroke="#cbd5e1" stroke-width="5" stroke-linecap="round"/>
  <path class="downflow" d="M 112 68 V 472"/>

  <polygon points="103,128 121,128 112,140" fill="#eab308"/>
  <polygon points="103,262 121,262 112,274" fill="#16a34a"/>
  <polygon points="103,396 121,396 112,408" fill="#14532d"/>

  <g transform="translate(0,18)">
    <ellipse cx="112" cy="84" rx="28" ry="6" fill="url(#wf-shadow)"/>
    <circle cx="112" cy="48" r="34" fill="url(#wf-orb)"/>
    <circle cx="112" cy="48" r="33" fill="none" stroke="#14532d" stroke-opacity="0.3" stroke-width="1.5"/>
    <ellipse cx="101" cy="30" rx="16" ry="8" transform="rotate(-28 101 30)" fill="url(#wf-gloss)"/>
    <text class="mono" x="112" y="55" text-anchor="middle" font-size="20" font-weight="800" fill="#14532d">01</text>

    <polygon points="180,14 396,14 382,42 180,42" fill="#14532d"/>
    <polygon points="396,14 408,14 394,42 382,42" fill="#facc15"/>
    <text class="mono" x="196" y="32" font-size="12" font-weight="800" letter-spacing="1.2" fill="#ffffff">STAGE 01 · ORIGINAL UI</text>

    <text class="sans" x="180" y="74" font-size="25" font-weight="800" fill="#0f172a">Design Layout &amp; Visual Hierarchy</text>
    <text class="sans" x="180" y="100" font-size="15.5" font-weight="500" fill="#475569">I design the page composition, visual style, color contrast, and user journey myself before any build starts.</text>
    <rect x="180" y="112" width="120" height="4" rx="2" fill="#facc15"/>

    <g transform="translate(960,18)">
      <polygon points="18,10 156,10 144,68 6,68" fill="#dcfce7"/>
      <polygon points="30,22 140,22 132,40 22,40" fill="#14532d"/>
      <rect x="24" y="48" width="46" height="10" rx="3" fill="#16a34a"/>
      <rect x="78" y="48" width="42" height="10" rx="3" fill="#eab308"/>
    </g>
  </g>

  <line x1="180" y1="146" x2="1120" y2="146" stroke="#e2e8f0" stroke-width="1.5" stroke-dasharray="6 6"/>

  <g transform="translate(0,152)">
    <ellipse cx="112" cy="84" rx="28" ry="6" fill="url(#wf-shadow)"/>
    <circle cx="112" cy="48" r="34" fill="url(#wf-orb-gold)"/>
    <circle cx="112" cy="48" r="33" fill="none" stroke="#a16207" stroke-opacity="0.35" stroke-width="1.5"/>
    <ellipse cx="101" cy="30" rx="16" ry="8" transform="rotate(-28 101 30)" fill="url(#wf-gloss)"/>
    <text class="mono" x="112" y="55" text-anchor="middle" font-size="20" font-weight="800" fill="#0f172a">02</text>

    <polygon points="180,14 402,14 388,42 180,42" fill="#facc15"/>
    <polygon points="402,14 414,14 400,42 388,42" fill="#14532d"/>
    <text class="mono" x="196" y="32" font-size="12" font-weight="800" letter-spacing="1.2" fill="#0f172a">STAGE 02 · AI BUILD LOOP</text>

    <text class="sans" x="180" y="74" font-size="25" font-weight="800" fill="#0f172a">Build Functionality With AI Workflows</text>
    <text class="sans" x="180" y="100" font-size="15.5" font-weight="500" fill="#475569">Turn my UI designs into working Next.js, Vite, and TypeScript builds through structured prompts and live iteration.</text>
    <rect x="180" y="112" width="120" height="4" rx="2" fill="#16a34a"/>

    <g transform="translate(960,18)">
      <circle cx="42" cy="38" r="22" fill="#fef9c3"/>
      <circle cx="112" cy="38" r="22" fill="#dcfce7"/>
      <path d="M64 38H90" stroke="#16a34a" stroke-width="4" stroke-linecap="round"/>
      <circle class="wfdot" cx="42" cy="38" r="7" fill="#eab308"/>
      <circle class="wfdot" cx="112" cy="38" r="7" fill="#14532d"/>
    </g>
  </g>

  <line x1="180" y1="280" x2="1120" y2="280" stroke="#e2e8f0" stroke-width="1.5" stroke-dasharray="6 6"/>

  <g transform="translate(0,286)">
    <ellipse cx="112" cy="84" rx="28" ry="6" fill="url(#wf-shadow)"/>
    <circle cx="112" cy="48" r="34" fill="url(#wf-orb)"/>
    <circle cx="112" cy="48" r="33" fill="none" stroke="#14532d" stroke-opacity="0.3" stroke-width="1.5"/>
    <ellipse cx="101" cy="30" rx="16" ry="8" transform="rotate(-28 101 30)" fill="url(#wf-gloss)"/>
    <text class="mono" x="112" y="55" text-anchor="middle" font-size="20" font-weight="800" fill="#14532d">03</text>

    <polygon points="180,14 406,14 392,42 180,42" fill="#16a34a"/>
    <polygon points="406,14 418,14 404,42 392,42" fill="#facc15"/>
    <text class="mono" x="196" y="32" font-size="12" font-weight="800" letter-spacing="1.2" fill="#ffffff">STAGE 03 · VERIFICATION</text>

    <text class="sans" x="180" y="74" font-size="25" font-weight="800" fill="#0f172a">Test Builds, Responsive Views &amp; Fixes</text>
    <text class="sans" x="180" y="100" font-size="15.5" font-weight="500" fill="#475569">Verify production exports, typechecks, and desktop-to-mobile responsiveness until every flow works cleanly.</text>
    <rect x="180" y="112" width="120" height="4" rx="2" fill="#facc15"/>

    <g transform="translate(960,18)">
      <path d="M22 44L44 64L84 20" fill="none" stroke="#16a34a" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="118" cy="44" r="18" fill="#dcfce7"/>
      <path d="M110 44L116 50L128 36" fill="none" stroke="#14532d" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
  </g>

  <line x1="180" y1="414" x2="1120" y2="414" stroke="#e2e8f0" stroke-width="1.5" stroke-dasharray="6 6"/>

  <g transform="translate(0,420)">
    <ellipse cx="112" cy="84" rx="28" ry="6" fill="url(#wf-shadow)"/>
    <circle cx="112" cy="48" r="34" fill="url(#wf-orb-gold)"/>
    <circle cx="112" cy="48" r="33" fill="none" stroke="#a16207" stroke-opacity="0.35" stroke-width="1.5"/>
    <ellipse cx="101" cy="30" rx="16" ry="8" transform="rotate(-28 101 30)" fill="url(#wf-gloss)"/>
    <text class="mono" x="112" y="55" text-anchor="middle" font-size="20" font-weight="800" fill="#0f172a">04</text>

    <polygon points="180,14 402,14 388,42 180,42" fill="#0f172a"/>
    <polygon points="402,14 414,14 400,42 388,42" fill="#facc15"/>
    <text class="mono" x="196" y="32" font-size="12" font-weight="800" letter-spacing="1.2" fill="#facc15">STAGE 04 · PUBLIC LAUNCH</text>

    <text class="sans" x="180" y="74" font-size="25" font-weight="800" fill="#0f172a">Deploy Live &amp; Package Reusable Templates</text>
    <text class="sans" x="180" y="100" font-size="15.5" font-weight="500" fill="#475569">Ship live to Cloudflare, Vercel, or GitHub Pages with clean setup guides so others can configure and reuse them.</text>
    <rect x="180" y="112" width="120" height="4" rx="2" fill="#14532d"/>

    <g transform="translate(960,14)">
      <circle cx="78" cy="42" r="28" fill="#14532d"/>
      <path d="M64 56L92 28M70 28H92V50" fill="none" stroke="#facc15" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
  </g>
</svg>
`;
}
function driveBannerSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="196" viewBox="0 0 1200 196" role="img" aria-label="Public Google Drive Folder for Assets, Designs and Source Packs">
  <defs>
    <linearGradient id="driveBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#ffffff"/>
      <stop offset="100%" stop-color="#f8fafc"/>
    </linearGradient>
    <linearGradient id="driveSide" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#14532d"/>
      <stop offset="100%" stop-color="#166534"/>
    </linearGradient>
    <linearGradient id="driveBtn" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#16a34a"/>
      <stop offset="100%" stop-color="#14532d"/>
    </linearGradient>
    <pattern id="driveGrid" width="24" height="24" patternUnits="userSpaceOnUse">
      <path d="M24 0H0V24" fill="none" stroke="#e2e8f0" stroke-width="1"/>
    </pattern>
  </defs>
  <rect width="1200" height="196" rx="16" fill="url(#driveBg)"/>
  <rect width="1200" height="196" rx="16" fill="url(#driveGrid)" opacity="0.55"/>
  <rect x="1" y="1" width="1198" height="194" rx="15" fill="none" stroke="#cbd5e1" stroke-width="1.5"/>
  <clipPath id="driveClip"><rect width="1200" height="196" rx="16"/></clipPath>
  <g clip-path="url(#driveClip)">
    <polygon points="0,0 248,0 186,196 0,196" fill="url(#driveSide)"/>
    <polygon points="248,0 266,0 204,196 186,196" fill="#facc15"/>
    <polygon points="266,0 276,0 214,196 204,196" fill="#22c55e" opacity="0.55"/>
  </g>
  <circle cx="104" cy="98" r="46" fill="#ffffff" opacity="0.14"/>
  <circle cx="104" cy="98" r="36" fill="#ffffff"/>
  <polygon points="104,74 118,97 90,97" fill="#16a34a"/>
  <polygon points="82,111 96,88 108,111" fill="#eab308"/>
  <polygon points="100,111 126,111 113,89" fill="#0f172a"/>
  <rect x="294" y="32" width="222" height="26" rx="13" fill="#dcfce7" stroke="#86efac" stroke-width="1"/>
  <text x="405" y="49" text-anchor="middle" font-family="${MONO}" font-size="11.5" font-weight="800" letter-spacing="1.1" fill="#14532d">PUBLIC GOOGLE DRIVE</text>
  <text x="294" y="95" font-family="${FONT}" font-size="28" font-weight="800" fill="#0f172a">Assets, Designs &amp; Source Packs</text>
  <text x="294" y="128" font-family="${FONT}" font-size="15.5" font-weight="500" fill="#475569">Shared folder with reusable UI assets, design files, and working source packs.</text>
  <text x="294" y="156" font-family="${MONO}" font-size="12.5" font-weight="700" fill="#64748b">PUBLIC ACCESS  ·  ASSETS  ·  DESIGNS  ·  SOURCES</text>
  <rect x="892" y="66" width="268" height="64" rx="12" fill="url(#driveBtn)"/>
  <rect x="892" y="66" width="12" height="64" rx="4" fill="#facc15"/>
  <text x="1032" y="104" text-anchor="middle" font-family="${FONT}" font-size="16" font-weight="800" letter-spacing="0.5" fill="#ffffff">OPEN DRIVE FOLDER  -&gt;</text>
</svg>
`;
}
function stackSphere(id: string, cx: number, cy: number, dataUri: string | null, fallback: string): string {
  const clipId = `stack-clip-${id}`;
  const center = dataUri
    ? `<circle cx="${cx}" cy="${cy}" r="11.5" fill="#ffffff"/>
<image href="${dataUri}" x="${cx - 9.5}" y="${cy - 9.5}" width="19" height="19" preserveAspectRatio="xMidYMid meet" clip-path="url(#${clipId})"/>`
    : `<text x="${cx}" y="${cy + 3.5}" text-anchor="middle" font-family="${MONO}" font-size="10.5" font-weight="800" fill="#14532d">${escapeXml(fallback)}</text>`;
  return `<g>
<defs><clipPath id="${clipId}"><circle cx="${cx}" cy="${cy}" r="9.5"/></clipPath></defs>
<ellipse cx="${cx}" cy="${cy + 20}" rx="15" ry="3.8" fill="url(#stack-shadow)"/>
<circle cx="${cx}" cy="${cy}" r="19" fill="url(#stack-orb)"/>
<circle cx="${cx}" cy="${cy}" r="18.4" fill="none" stroke="#14532d" stroke-opacity="0.3" stroke-width="1"/>
${center}
<ellipse cx="${cx - 5}" cy="${cy - 8.5}" rx="8.5" ry="4.5" transform="rotate(-30 ${cx - 5} ${cy - 8.5})" fill="url(#stack-gloss)"/>
<path d="M${cx - 11} ${cy + 11}Q${cx} ${cy + 19} ${cx + 11} ${cy + 11}Q${cx} ${cy + 15.5} ${cx - 11} ${cy + 11}Z" fill="#ffffff" opacity="0.65"/>
</g>`;
}
async function buildStackSvg(repos: Repo[]): Promise<string> {
  const iconEntries = await Promise.all(
    STACK_STAGES.flatMap((stage, sIdx) =>
      stage.tools.map(async (tool, tIdx) => ({
        key: `${sIdx}-${tIdx}`,
        dataUri: await faviconDataUri([`https://www.google.com/s2/favicons?domain=${tool.domain}&sz=128`]),
      })),
    ),
  );
  const iconMap = new Map(iconEntries.map((item) => [item.key, item.dataUri]));
  const langCounts = new Map<string, number>();
  for (const repo of repos) {
    if (repo.private || repo.archived || repo.fork || repo.name.toLowerCase() === OWNER.toLowerCase()) continue;
    if (!repo.language) continue;
    langCounts.set(repo.language, (langCounts.get(repo.language) ?? 0) + 1);
  }
  const topLangs = [...langCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  const langTotal = topLangs.reduce((sum, [, count]) => sum + count, 0);
  const langColors = ["#14532d", "#16a34a", "#eab308", "#0f172a"];
  const langSummary = topLangs.length
    ? topLangs.map(([label, count]) => `${label} (${count})`).join("  ·  ")
    : "TypeScript  ·  Next.js  ·  HTML / CSS";
  const barWidth = 1144;
  let barCursor = 28;
  const langBarSegments = topLangs.length
    ? topLangs
        .map(([, count], index) => {
          const isLast = index === topLangs.length - 1;
          const segWidth = isLast ? 28 + barWidth - barCursor : Math.max(24, Math.round((count / langTotal) * barWidth));
          const rect = `<rect x="${barCursor}" y="382" width="${segWidth}" height="10" fill="${langColors[index % langColors.length]}"/>`;
          barCursor += segWidth;
          return rect;
        })
        .join("")
    : `<rect x="28" y="382" width="${barWidth}" height="10" fill="url(#stack-bar-fallback)"/>`;
  const cardsSvg = STACK_STAGES.map((stage, sIdx) => {
    const cardX = 28 + sIdx * 290;
    const cardY = 86;
    const rowsSvg = stage.tools
      .map((tool, tIdx) => {
        const rowY = 74 + tIdx * 66;
        const orb = stackSphere(`${sIdx}-${tIdx}`, 38, rowY + 20, iconMap.get(`${sIdx}-${tIdx}`) ?? null, tool.fallback);
        const divider =
          tIdx < stage.tools.length - 1
            ? `<line x1="16" y1="${rowY + 52}" x2="254" y2="${rowY + 52}" stroke="#e2e8f0" stroke-width="1"/>`
            : "";
        return `${orb}
<text class="sans" x="68" y="${rowY + 16}" fill="#0f172a" font-size="14.5" font-weight="700">${escapeXml(tool.name)}</text>
<text class="mono" x="68" y="${rowY + 33}" fill="#64748b" font-size="11">${escapeXml(tool.role)}</text>
${divider}`;
      })
      .join("\n");
    const connector =
      sIdx < STACK_STAGES.length - 1 ? `<path class="flow" d="M ${cardX + 270} 222 H ${cardX + 290}"/>` : "";
    return `${connector}
<g transform="translate(${cardX},${cardY})">
<rect width="270" height="274" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
<rect width="270" height="54" rx="14" fill="#f8fafc"/>
<rect y="40" width="270" height="14" fill="#f8fafc"/>
<line x1="0" y1="54" x2="270" y2="54" stroke="#e2e8f0"/>
<rect x="14" y="15" width="38" height="24" rx="6" fill="${stage.badgeBg}"/>
<text class="mono" x="33" y="31" fill="${stage.badgeFg}" font-size="11" font-weight="800" text-anchor="middle">${stage.step}</text>
<text class="sans" x="62" y="32" fill="#0f172a" font-size="15.5" font-weight="800">${escapeXml(stage.title)}</text>
<rect x="242" y="22" width="12" height="10" rx="3" fill="${stage.accent}"/>
${rowsSvg}
</g>`;
  }).join("\n");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="414" viewBox="0 0 1200 414" role="img" aria-label="Build Pipeline, Languages, Management and Deployment">
<defs>
<radialGradient id="stack-orb" cx="0.36" cy="0.3" r="0.74">
<stop offset="0" stop-color="#ffffff"/>
<stop offset="0.38" stop-color="#ecfdf5"/>
<stop offset="0.68" stop-color="#a7f3d0"/>
<stop offset="0.88" stop-color="#34d399"/>
<stop offset="1" stop-color="#14532d"/>
</radialGradient>
<radialGradient id="stack-shadow">
<stop offset="0" stop-color="#0f172a" stop-opacity="0.32"/>
<stop offset="1" stop-color="#0f172a" stop-opacity="0"/>
</radialGradient>
<linearGradient id="stack-gloss" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#ffffff" stop-opacity="0.95"/>
<stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
</linearGradient>
<linearGradient id="stack-bar-fallback" x1="0" y1="0" x2="1" y2="0">
<stop offset="0" stop-color="#14532d"/>
<stop offset="0.65" stop-color="#16a34a"/>
<stop offset="1" stop-color="#facc15"/>
</linearGradient>
<clipPath id="stack-bar-clip"><rect x="28" y="382" width="1144" height="10" rx="5"/></clipPath>
</defs>
<style>
.sans{font-family:${FONT}}
.mono{font-family:${MONO}}
.flow{stroke:#16a34a;stroke-width:2.5;stroke-dasharray:5 5;fill:none;animation:fl 1.4s linear infinite}
.pulse{animation:pu 2.6s ease-in-out infinite}
@keyframes fl{to{stroke-dashoffset:-20}}
@keyframes pu{0%,100%{opacity:1}50%{opacity:.25}}
@media (prefers-reduced-motion:reduce){.flow,.pulse{animation:none}}
</style>
<rect width="1200" height="414" rx="18" fill="#f1f5f9"/>
<rect x="1" y="1" width="1198" height="412" rx="17" fill="none" stroke="#cbd5e1" stroke-width="1.5"/>
<polygon points="0,0 448,0 412,66 0,66" fill="#14532d"/>
<polygon points="448,0 460,0 424,66 412,66" fill="#facc15"/>
<circle class="pulse" cx="30" cy="33" r="5" fill="#22c55e"/>
<text class="sans" x="48" y="39" fill="#ffffff" font-size="18.5" font-weight="800">HOW PROJECTS ARE BUILT &amp; SHIPPED</text>
<text class="mono" x="1170" y="28" fill="#64748b" font-size="10.5" font-weight="700" text-anchor="end">DETECTED REPOSITORY LANGUAGES</text>
<text class="mono" x="1170" y="48" fill="#14532d" font-size="12.5" font-weight="800" text-anchor="end">${escapeXml(langSummary)}</text>
${cardsSvg}
<rect x="28" y="382" width="1144" height="10" rx="5" fill="#e2e8f0"/>
<g clip-path="url(#stack-bar-clip)">${langBarSegments}</g>
</svg>
`;
}
function formatName(name: string): string {
  return name
    .split(/[-_]+/)
    .filter(Boolean)
    .map((word) => word[0].toUpperCase() + word.slice(1))
    .join(" ");
}
function liveUrl(homepage: string | null): URL | null {
  const value = homepage?.trim();
  if (!value) return null;
  const url = toPublicUrl(/^[a-z][a-z\d+.-]*:/i.test(value) ? value : `https://${value}`);
  if (!url) return null;
  if (url.hostname === "github.com" && url.pathname.toLowerCase().startsWith(`/${OWNER}/`)) return null;
  return url;
}
async function buildEntry(repo: Repo, outDir: string): Promise<Entry> {
  console.log(`- ${repo.name}`);
  const live = liveUrl(repo.homepage);
  let meta: PageMeta = { icons: [] };
  if (live) {
    const page = await download(live, MAX_HTML_BYTES, true);
    if (page && page.type.includes("html")) {
      try {
        meta = parsePage(decodeText(page), page.url);
      } catch (error) {
        console.warn(`  could not parse ${live.host}: ${(error as Error).message}`);
      }
    }
  }
  const title = clean(meta.title, 90) || clean(formatName(repo.name), 90) || repo.name;
  const description =
    clean(meta.description, 280) || clean(repo.description, 280) || "No description has been added yet.";
  let og = meta.image ? await saveOgImage(meta.image, outDir, repo.name) : null;
  if (!og) {
    og = `${repo.name}-og.svg`;
    await writeFile(path.join(outDir, og), ogCard(repo, title, description));
  }
  const candidates = live
    ? [...meta.icons.slice(0, 4), `https://www.google.com/s2/favicons?domain=${live.hostname}&sz=128`]
    : [];
  const icon = `${repo.name}-icon.svg`;
  await writeFile(path.join(outDir, icon), sphereIcon(repo.name, await faviconDataUri(candidates)));
  const label = live ? live.hostname.replace(/^www\./, "") : `github.com/${OWNER}/${repo.name}`;
  const link = `${repo.name}-link.svg`;
  await writeFile(path.join(outDir, link), linkPill(label, Boolean(live)));
  return {
    title,
    description,
    target: live?.href ?? repo.html_url,
    repoUrl: repo.html_url,
    isLive: Boolean(live),
    og,
    icon,
    link,
    label,
  };
}
function renderEntry(entry: Entry): string {
  const asset = (file: string) => `assets/generated/${encodeURIComponent(file)}`;
  const target = escapeXml(entry.target);
  const source = entry.isLive ? ` &nbsp; <a href="${escapeXml(entry.repoUrl)}">Source</a>` : "";
  return [
    `<a href="${target}"><img src="${asset(entry.og)}" alt="${escapeXml(entry.title)}" width="100%"></a>`,
    `<p><a href="${target}"><img src="${asset(entry.icon)}" width="42" align="absmiddle" alt=""></a> &nbsp; <a href="${target}"><img src="${asset(entry.link)}" height="28" align="absmiddle" alt="Visit ${escapeXml(entry.label)}"></a>${source}</p>`,
    `<h3><a href="${target}">${escapeXml(entry.title)}</a></h3>`,
    `<p>${escapeXml(entry.description)}</p>`,
    "<br />",
    "---",
  ].join("\n\n");
}
function renderReadme(entries: Entry[]): string {
  const showcase = entries.length
    ? entries.map(renderEntry).join("\n\n<br />\n\n")
    : `<p align="center">Public repositories tagged with the <code>${TOPIC}</code> topic appear here automatically after sync.</p>\n\n<br />\n\n---`;
  return `<div align="center">
  <a href="#sajitha-heshan--web-builder--ui-designer">
    <img src="assets/hero.svg" alt="Sajitha Heshan. Web platforms, AI sites, blogs and UI templates." width="100%" />
  </a>
</div>

<br />

<div align="center">
  <h2>Sajitha Heshan · Web Builder &amp; UI Designer</h2>
  <p>
    I design my own UI layouts, visual styles, and product structures from scratch, and build functional web platforms using AI-assisted workflows ("vibe coding").
  </p>
  <p>
    My work focuses on clear visual structure, practical user flows, fast deployments, and reusable templates that run cleanly online.
  </p>
</div>

<br />
<hr />
<br />

<div align="center">
  <h2>How Projects Go From Idea to Live</h2>
  <p>My four-stage process from designing the original UI to shipping the working site online.</p>
  <br />
  <a href="#how-projects-go-from-idea-to-live">
    <img src="assets/workflow-flow.svg" alt="Four-stage workflow from original UI design to public deployment" width="100%" />
  </a>
  <br /><br />
  <details>
    <summary><strong>Tap here to expand workflow breakdown</strong></summary>
    <br />
    <p>
      <strong>01 · Design Layout &amp; Hierarchy</strong> — Map out pages, visual contrast, typography, and user paths from scratch.<br />
      <strong>02 · AI Build Loop</strong> — Convert those UI designs into TypeScript, Next.js, or Vite code through structured AI prompting.<br />
      <strong>03 · Verify &amp; Refine</strong> — Run production builds, typechecks, and desktop/mobile checks until every flow behaves properly.<br />
      <strong>04 · Public Launch</strong> — Deploy live demos on Cloudflare, Vercel, or GitHub Pages with clear setup guides.
    </p>
  </details>
</div>

<br />
<hr />
<br />

<div align="center">
  <h2>What I Build</h2>
  <p>Main categories of web products, AI sites, content platforms, and UI templates I build and ship.</p>
  <br />
  <a href="#what-i-build">
    <img src="assets/what-i-build.svg" alt="Web Platforms, AI Web Apps, Blogs and UI Templates" width="100%" />
  </a>
  <br /><br />
  <details>
    <summary><strong>Tap here to expand build focus</strong></summary>
    <br />
    <p>
      <strong>Web Platforms</strong> — Complete web systems, dashboards, and side-income products.<br />
      <strong>AI Web Apps</strong> — Practical AI interfaces, API integrations, and automated content tools.<br />
      <strong>Blogs &amp; Content</strong> — Fast static blogs with Markdown pipelines, SEO, RSS feeds, and sitemaps.<br />
      <strong>UI Templates</strong> — Config-driven Next.js and Vite templates ready for clean deployment.
    </p>
  </details>
</div>

<br />
<hr />
<br />

<div align="center">
  <h2>Architecture &amp; Delivery Pipeline</h2>
  <p>Languages detected across my public repositories alongside the AI tools, automation steps, and hosts used to ship them.</p>
  <br />
  <a href="#architecture--delivery-pipeline">
    <img src="assets/stack.svg" alt="Build Pipeline, Languages, Management and Deployment" width="100%" />
  </a>
  <br /><br />
  <details>
    <summary><strong>Tap here to expand pipeline details</strong></summary>
    <br />
    <p>
      <strong>01 · Languages &amp; UI</strong> — TypeScript, Next.js, Tailwind CSS<br />
      <strong>02 · Build &amp; Manage</strong> — Claude AI, GitHub, Drizzle ORM<br />
      <strong>03 · Middle Process</strong> — GitHub Actions, Vite, Node.js sync &amp; scrapers<br />
      <strong>04 · Deployment</strong> — Cloudflare Pages, Vercel, GitHub Pages
    </p>
  </details>
</div>

<br />
<hr />
<br />

<div align="center">
  <h2>Public Assets, Designs &amp; Sources</h2>
  <p>Open Google Drive folder where I share reusable UI assets, design files, and working source packs.</p>
  <br />
  <a href="${DRIVE_URL}">
    <img src="assets/drive-vault.svg" alt="Open Public Google Drive Folder" width="100%" />
  </a>
</div>

<br />
<hr />
<br />

<div align="center">
  <h2>Selected Showcase</h2>
  <p>Public repositories tagged with <code>${TOPIC}</code>, synced with live OG previews and site icons.</p>
</div>

<br />

${showcase}

<br />

<div align="center">
  <h2>Get In Touch</h2>
  <p>Open for web template requests, UI builds, or direct project inquiries.</p>
  <br />
  <a href="mailto:${EMAIL}">
    <img src="assets/contact-banner.svg" alt="Get in touch: ${EMAIL}. Sri Lanka (UTC+05:30). github.com/${OWNER}" width="100%" />
  </a>
</div>

<br />

<p align="center">
  <sub>Sajitha Heshan · <code>github.com/${OWNER}</code> · Sri Lanka (UTC+05:30)</sub>
</p>
`;
}
async function fetchRepos(): Promise<Repo[]> {
  const headers: Record<string, string> = {
    accept: "application/vnd.github+json",
    "user-agent": USER_AGENT,
    "x-github-api-version": "2022-11-28",
  };
  if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const repos: Repo[] = [];
  for (let page = 1; ; page++) {
    const response = await fetch(
      `https://api.github.com/users/${OWNER}/repos?type=owner&per_page=100&page=${page}`,
      { headers, signal: AbortSignal.timeout(20_000) },
    );
    if (!response.ok) {
      const hint = response.status === 403 || response.status === 429 ? " (rate limited, set GITHUB_TOKEN)" : "";
      throw new Error(`GitHub API returned ${response.status}${hint}`);
    }
    const batch = (await response.json()) as Repo[];
    repos.push(...batch);
    if (batch.length < 100) return repos;
  }
}
export function selectRepos(repos: Repo[]): Repo[] {
  return repos
    .filter(
      (repo) =>
        !repo.private &&
        !repo.archived &&
        repo.name.toLowerCase() !== OWNER.toLowerCase() &&
        repo.topics?.includes(TOPIC),
    )
    .sort((a, b) => Date.parse(b.pushed_at) - Date.parse(a.pushed_at));
}
export async function generate(repos: Repo[], rootDir: string): Promise<number> {
  const assetsDir = path.join(rootDir, "assets");
  const finalDir = path.join(assetsDir, "generated");
  const tempDir = path.join(assetsDir, ".generated-tmp");
  await rm(tempDir, { recursive: true, force: true });
  await mkdir(tempDir, { recursive: true });
  const entries: Entry[] = [];
  for (const repo of selectRepos(repos)) entries.push(await buildEntry(repo, tempDir));
  await rm(finalDir, { recursive: true, force: true });
  await rename(tempDir, finalDir);
  await writeFile(path.join(assetsDir, "what-i-build.svg"), whatIBuildSvg());
  await writeFile(path.join(assetsDir, "workflow-flow.svg"), workflowFlowSvg());
  await writeFile(path.join(assetsDir, "drive-vault.svg"), driveBannerSvg());
  await writeFile(path.join(assetsDir, "stack.svg"), await buildStackSvg(repos));
  await writeFile(path.join(rootDir, "README.md"), renderReadme(entries));
  return entries.length;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  fetchRepos()
    .then((repos) => generate(repos, rootDir))
    .then((count) => console.log(`README updated with ${count} showcase project(s).`))
    .catch((error: Error) => {
      console.error(error.message);
      process.exitCode = 1;
    });
}
