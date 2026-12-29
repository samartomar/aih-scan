// Bounded regular-file-only tar transport for reviewed prepared candidates. No archive code runs.
import { createHash } from "node:crypto";
import { lookup } from "node:dns";
import { chmodSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { isIP } from "node:net";
import { dirname, join } from "node:path";

export const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024;
export const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
export const need = (condition, message) => { if (!condition) throw new Error(message); };
export const plainText = (value) => [...value].every((character) => character.codePointAt(0) >= 32 && character.codePointAt(0) !== 127);
export function safePath(value) {
  need(typeof value === "string" && value.length > 0 && plainText(value) && !/[\\:]/u.test(value), "Invalid relative path");
  need(!value.startsWith("/") && value.split("/").every((part) => part !== "" && part !== "." && part !== ".." && part !== ".git"), "Unsafe relative path");
  return value;
}
const octal = (bytes) => {
  const text = bytes.toString("ascii").replace(/\0.*$/s, "").trim();
  need(/^[0-7]+$/.test(text), "Invalid tar number");
  const value = Number.parseInt(text, 8);
  need(Number.isSafeInteger(value) && value >= 0, "Invalid tar number");
  return value;
};
const tarText = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, bytes.indexOf(0) < 0 ? bytes.length : bytes.indexOf(0)));
export function readArchive(bytes) {
  need(bytes.length <= MAX_ARCHIVE_BYTES && bytes.length % 512 === 0, "Archive exceeds bounds or is truncated");
  const entries = new Map();
  for (let offset = 0; offset < bytes.length; ) {
    const header = bytes.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      need(bytes.length - offset >= 1024 && bytes.subarray(offset).every((byte) => byte === 0), "Missing or unexpected data after tar terminator");
      return entries;
    }
    const expected = octal(header.subarray(148, 156));
    const checked = Buffer.from(header); checked.fill(32, 148, 156);
    need(checked.reduce((sum, byte) => sum + byte, 0) === expected, "Tar checksum mismatch");
    const prefix = tarText(header.subarray(345, 500)), name = tarText(header.subarray(0, 100));
    const type = header[156];
    need(type === 0 || type === 48 || type === 53, "Archive links and special entries are refused");
    const path = safePath(`${prefix ? `${prefix}/` : ""}${name}`.replace(/\/$/, ""));
    need(!entries.has(path), "Duplicate archive path");
    const size = octal(header.subarray(124, 136));
    need(offset + 512 + size <= bytes.length, "Truncated archive entry");
    need(type !== 53 || size === 0, "Invalid archive directory");
    entries.set(path, { type: type === 53 ? "directory" : "file", mode: octal(header.subarray(100, 108)), bytes: bytes.subarray(offset + 512, offset + 512 + size) });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  throw new Error("Missing tar terminator");
}
export function extractArchive(bytes, out) {
  const entries = readArchive(bytes);
  // Validate ancestor types before writing any supplied path.
  for (const [path] of entries) {
    const parts = path.split("/");
    for (let index = 1; index < parts.length; index++) need(entries.get(parts.slice(0, index).join("/"))?.type !== "file", "Archive file is a parent directory");
  }
  mkdirSync(out); // An existing destination, including a link, is refused.
  for (const [path, entry] of entries) {
    const target = join(out, ...path.split("/"));
    if (entry.type === "directory") { mkdirSync(target, { recursive: true }); continue; }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, entry.bytes, { flag: "wx", mode: entry.mode & 0o111 ? 0o755 : 0o644 });
    if (process.platform !== "win32") chmodSync(target, entry.mode & 0o111 ? 0o755 : 0o644);
  }
}
export function writeArchive(entries, out) {
  const chunks = [];
  let length = 1024;
  const number = (header, value, at, width) => header.write(`${value.toString(8).padStart(width - 1, "0")}\0`, at, width, "ascii");
  for (const entry of [...entries].sort((a, b) => a.path < b.path ? -1 : 1)) {
    safePath(entry.path);
    const encoded = Buffer.from(entry.path);
    let name = entry.path, prefix = "";
    if (encoded.length > 100) {
      const split = entry.path.lastIndexOf("/");
      prefix = entry.path.slice(0, split); name = entry.path.slice(split + 1);
    }
    need(Buffer.byteLength(name) <= 100 && Buffer.byteLength(prefix) <= 155, "Path cannot be represented by the bounded ustar transport");
    const bytes = entry.bytes ?? readFileSync(entry.file);
    length += 512 + Math.ceil(bytes.length / 512) * 512;
    need(length <= MAX_ARCHIVE_BYTES, "Candidate archive exceeds 512 MiB; select an explicit smaller batch");
    const header = Buffer.alloc(512);
    header.write(name); header.write(prefix, 345); header.write("ustar\0", 257); header.write("00", 263);
    number(header, entry.mode === "100755" ? 0o755 : 0o644, 100, 8);
    number(header, 0, 108, 8); number(header, 0, 116, 8); number(header, bytes.length, 124, 12); number(header, 0, 136, 12);
    header[156] = 48; header.fill(32, 148, 156);
    number(header, header.reduce((sum, byte) => sum + byte, 0), 148, 8);
    chunks.push(header, bytes, Buffer.alloc((512 - bytes.length % 512) % 512));
  }
  chunks.push(Buffer.alloc(1024));
  writeFileSync(out, Buffer.concat(chunks), { flag: "wx" });
  return { sha256: digest(readFileSync(out)), bytes: length };
}
const publicAddress = (address) => {
  if (address.includes(":")) return /^[23][0-9a-f]{3}:/i.test(address); // Globally routed IPv6 only; no mapped/private forms.
  const [a, b, c] = address.split(".").map(Number);
  return a > 0 && a < 224 && a !== 10 && a !== 127 && !(a === 169 && b === 254) && !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && (b === 168 || b === 0 || b === 2)) && !(a === 100 && b >= 64 && b <= 127) && !(a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) && !(a === 203 && b === 0 && c === 113);
};
export function validateReleaseAsset(value) {
  need(value && Object.keys(value).sort().join(",") === "assetId,name,repository" && /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/.test(value.repository) && value.repository.split("/").every((part) => part !== "." && part !== "..") && Number.isSafeInteger(value.assetId) && value.assetId > 0 && /^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$/.test(value.name), "Invalid public release asset identity");
}
function publicUrl(value, allowQuery = false) {
  let url;
  try { url = new URL(value); } catch { throw new Error("Import URL policy refused"); }
  need(url.protocol === "https:" && !url.username && !url.password && (allowQuery || !url.search) && !url.hash && (!url.port || url.port === "443"), "Import needs a public terminal HTTPS URL without credentials or query parameters");
  const literal = url.hostname.replace(/^\[|\]$/g, "");
  need(!isIP(literal) || publicAddress(literal), "Non-public import address refused");
  return url;
}
// Binary downloads and default calls send no authorization/cookies. An explicit githubToken is sent
// only on api.github.com metadata requests. Each connection pins only public DNS answers.
function responseBytes(url, maxBytes, deadline, allowRedirect = false, accept = "application/octet-stream", githubToken) {
  return new Promise((resolveBytes, reject) => {
    const fail = (message) => reject(new Error(message));
    const headers = { "user-agent": "aih-scan-prepared-import", accept };
    if (githubToken !== undefined && new URL(url).hostname === "api.github.com") headers.authorization = `Bearer ${githubToken}`;
    let timedOut = false;
    const child = request(url, { headers, timeout: Math.max(1, deadline - Date.now()), lookup(host, options, callback) {
      lookup(host, { all: true, verbatim: true }, (error, answers) => {
        if (error || !answers?.length || answers.some(({ address }) => !publicAddress(address))) { callback(new Error("Non-public import address or DNS failure")); return; }
        if (options.all) callback(null, answers); else callback(null, answers[0].address, answers[0].family);
      });
    } }, (response) => {
      if (allowRedirect && [302, 303, 307, 308].includes(response.statusCode)) {
        const location = response.headers.location; response.destroy(); clearTimeout(timer); resolveBytes({ location }); return;
      }
      if (response.statusCode !== 200) { response.destroy(); fail(`Import response refused (HTTP ${response.statusCode} from ${new URL(url).hostname}; redirects are not followed)`); return; }
      let size = 0; const chunks = [];
      response.on("data", (chunk) => { size += chunk.length; if (size > maxBytes) response.destroy(new Error("Import response exceeds byte bound")); else chunks.push(chunk); });
      response.once("error", () => fail("Import response failed or exceeded byte bound"));
      response.once("end", () => { clearTimeout(timer); resolveBytes({ bytes: Buffer.concat(chunks) }); });
    });
    const timer = setTimeout(() => { timedOut = true; child.destroy(new Error("Import download timed out")); }, Math.max(1, deadline - Date.now()));
    child.once("timeout", () => { timedOut = true; child.destroy(); });
    child.once("error", () => { clearTimeout(timer); fail(timedOut ? `Import download timed out (${new URL(url).hostname})` : `Import transport failed (${new URL(url).hostname})`); });
    child.once("close", () => clearTimeout(timer)); child.end();
  });
}
export async function downloadArchive(descriptor, out, options = {}) {
  need(/^[0-9a-f]{64}$/.test(descriptor.sha256), "Invalid archive digest");
  const githubToken = options?.githubToken;
  need(githubToken === undefined || (typeof githubToken === "string" && githubToken.length >= 1 && githubToken.length <= 512 && /^[\x21-\x7e]+$/.test(githubToken)), "Invalid GitHub metadata token format");
  const deadline = Date.now() + 120000;
  let bytes;
  if (descriptor.githubRelease) {
    validateReleaseAsset(descriptor.githubRelease);
    const asset = descriptor.githubRelease;
    const api = `https://api.github.com/repos/${asset.repository}/releases/assets/${asset.assetId}`;
    const metadata = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode((await responseBytes(publicUrl(api), 65536, deadline, false, "application/vnd.github+json", githubToken)).bytes));
    need(metadata.id === asset.assetId && metadata.name === asset.name && metadata.state === "uploaded" && metadata.url === api && Number.isSafeInteger(metadata.size) && metadata.size > 0 && metadata.size <= MAX_ARCHIVE_BYTES, "Public release asset metadata mismatch");
    const browser = publicUrl(metadata.browser_download_url);
    const prefix = `/${asset.repository}/releases/download/`;
    need(browser.hostname === "github.com" && browser.pathname.startsWith(prefix) && browser.pathname.slice(prefix.length).split("/").length === 2 && browser.pathname.endsWith(`/${asset.name}`), "Public release asset download identity mismatch");
    const first = await responseBytes(browser, MAX_ARCHIVE_BYTES, deadline, true);
    if (first.location !== undefined) {
      const terminal = publicUrl(first.location, true);
      need(terminal.hostname === "release-assets.githubusercontent.com" && /^\/github-production-release-asset\/[^/]+\/[^/]+$/.test(terminal.pathname), "Release asset redirect refused");
      bytes = (await responseBytes(terminal, MAX_ARCHIVE_BYTES, deadline)).bytes;
    } else bytes = first.bytes;
    need(bytes.length === metadata.size, "Public release asset size mismatch");
  } else {
    const url = publicUrl(descriptor.url);
    need(Array.isArray(descriptor.allowedHosts) && descriptor.allowedHosts.includes(url.hostname), "Import host is not explicitly allowed");
    bytes = (await responseBytes(url, MAX_ARCHIVE_BYTES, deadline)).bytes;
  }
  need(digest(bytes) === descriptor.sha256, "Import archive digest mismatch");
  need(lstatSync(dirname(out)).isDirectory(), "Import parent is not a directory");
  writeFileSync(out, bytes, { flag: "wx" });
}
