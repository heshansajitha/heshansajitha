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
const TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 1_500_000;
const MAX_OG_BYTES = 5_000_000;
const MAX_ICON_BYTES = 1_000_000;
const USER_AGENT = `Mozilla/5.0 (compatible; ${OWNER}-showcase/1.0; +https://github.com/${OWNER})`;
const FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif";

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
    `<p><img src="${asset(entry.icon)}" width="42" align="absmiddle" alt=""> &nbsp; <a href="${target}"><img src="${asset(entry.link)}" height="28" align="absmiddle" alt="Visit ${escapeXml(entry.label)}"></a>${source}</p>`,
    `<h3><a href="${target}">${escapeXml(entry.title)}</a></h3>`,
    `<p>${escapeXml(entry.description)}</p>`,
    "---",
  ].join("\n\n");
}

function renderReadme(entries: Entry[]): string {
  const showcase = entries.length
    ? entries.map(renderEntry).join("\n\n")
    : `Nothing is listed here yet. Public repositories tagged with the \`${TOPIC}\` topic show up after the next sync.\n\n---`;

  return `<img src="assets/hero.svg" alt="Sajitha Heshan. Web platforms, AI sites, blogs and UI templates." width="100%">

I'm Sajitha, a self-taught developer in Sri Lanka. I build web platforms, blogs, AI-powered web apps, UI templates and practical online systems from scratch, using AI-assisted workflows. I don't have a CS degree. My focus is getting a working product online.

**Stack I use:** Next.js · React · TypeScript · Vite · Tailwind CSS · Drizzle ORM · Three.js · Cloudflare Pages · GitHub Actions

## Showcase

${showcase}

<a href="mailto:${EMAIL}"><img src="assets/contact-banner.svg" alt="Get in touch: ${EMAIL}. Sri Lanka (UTC+05:30). github.com/${OWNER}" width="100%"></a>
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
  const finalDir = path.join(rootDir, "assets", "generated");
  const tempDir = path.join(rootDir, "assets", ".generated-tmp");
  await rm(tempDir, { recursive: true, force: true });
  await mkdir(tempDir, { recursive: true });

  const entries: Entry[] = [];
  for (const repo of selectRepos(repos)) entries.push(await buildEntry(repo, tempDir));

  await rm(finalDir, { recursive: true, force: true });
  await rename(tempDir, finalDir);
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
