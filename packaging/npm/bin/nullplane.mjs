#!/usr/bin/env node
/**
 * Nullplane - Zero-Dependency npx Wrapper
 *
 * Security guarantees:
 *   - 0 external npm dependencies (Node.js built-ins only)
 *   - Strict release version tag regex validation
 *   - HTTPS TLS 1.2+ only (rejects non-HTTPS redirects fail-closed)
 *   - Fail-closed SHA-256 verification against canonical SHA256SUMS via node:crypto
 *   - Refuses symlinked cache directories, binaries, and checksum sidecars
 *   - Spawns native binary directly with shell: false, forwarding stdio, args, and exact exit code
 */

import { spawn } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  createReadStream,
  createWriteStream,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const VERSION_REGEX = /^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$/;
export const RELEASE_REPO = "marselnenaj/nullplane";

const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const SHA256SUMS_LINE_REGEX = /^([0-9a-fA-F]{64})[ \t]+\*?([^\s/\\]+)$/;
const MAX_REDIRECTS = 5;
const MAX_CHECKSUMS_BYTES = 1024 * 1024; // 1 MiB
const MAX_BINARY_BYTES = 64 * 1024 * 1024; // 64 MiB
const REQUEST_TIMEOUT_MS = 120_000;

/**
 * Read package.json version alongside this wrapper.
 */
export function getPackageVersion() {
  const pkgPath = new URL("../package.json", import.meta.url);
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  if (typeof pkg.version !== "string" || pkg.version.length === 0) {
    throw new Error("ERROR: Invalid version in packaging/npm/package.json.");
  }
  return pkg.version;
}

/**
 * Strictly validate a release tag (e.g. v0.9.0).
 */
export function validateVersion(version) {
  if (typeof version !== "string" || !VERSION_REGEX.test(version)) {
    throw new Error(`ERROR: Invalid release tag '${String(version)}'.`);
  }
  return version;
}

/**
 * Resolve the canonical Nullplane release asset name for a Node platform/arch pair.
 * Fails closed on unsupported OS or CPU architecture.
 */
export function resolvePlatformAsset(platform = process.platform, arch = process.arch) {
  if (platform === "linux") {
    if (arch === "x64") return "nullplane-linux-x86_64-musl";
    if (arch === "arm64") return "nullplane-linux-aarch64-musl";
    throw new Error(`ERROR: Unsupported Linux architecture '${arch}' (expected x64 or arm64).`);
  }
  if (platform === "darwin") {
    if (arch === "arm64") return "nullplane-darwin-arm64";
    if (arch === "x64") return "nullplane-darwin-x86_64";
    throw new Error(`ERROR: Unsupported macOS architecture '${arch}' (expected arm64 or x64).`);
  }
  if (platform === "win32") {
    if (arch === "x64") return "nullplane-windows-x86_64.exe";
    throw new Error(`ERROR: Unsupported Windows architecture '${arch}' (expected x64).`);
  }
  throw new Error(
    `ERROR: Unsupported platform '${platform}/${arch}'. Build from source with: cargo build --release --offline --locked`,
  );
}

/**
 * Parse canonical SHA256SUMS content and return the unique lowercase SHA-256 hex digest
 * for the requested asset. Fails closed on missing, malformed, or duplicate entries.
 */
export function parseSha256Sums(content, asset) {
  if (typeof content !== "string") {
    throw new Error("ERROR: SHA256SUMS content must be a string.");
  }
  if (typeof asset !== "string" || asset.length === 0 || /[\s/\\]/.test(asset)) {
    throw new Error(`ERROR: Invalid asset name '${String(asset)}'.`);
  }

  const matches = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    const match = SHA256SUMS_LINE_REGEX.exec(line);
    if (!match) continue;
    const digest = match[1].toLowerCase();
    const fileName = match[2];
    if (fileName === asset) {
      matches.push(digest);
    }
  }

  if (matches.length !== 1) {
    throw new Error(
      `ERROR: Expected exactly 1 valid SHA-256 entry for '${asset}' in SHA256SUMS (found ${matches.length}; aborting fail-closed).`,
    );
  }

  return matches[0];
}

/**
 * Resolve cache directory and file paths for a validated version tag and asset.
 */
export function resolveCachePaths({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
  version,
  asset,
}) {
  validateVersion(version);
  if (typeof asset !== "string" || asset.length === 0 || /[\s/\\]/.test(asset)) {
    throw new Error(`ERROR: Invalid asset name '${String(asset)}'.`);
  }

  const pathMod = platform === "win32" ? path.win32 : path.posix;
  let cacheRoot;
  if (env.NULLPLANE_CACHE_DIR && env.NULLPLANE_CACHE_DIR.trim().length > 0) {
    const rawCacheDir = env.NULLPLANE_CACHE_DIR.trim();
    if (/[\x00-\x1f\x7f]/.test(rawCacheDir)) {
      throw new Error("ERROR: Invalid NULLPLANE_CACHE_DIR (contains NUL or ASCII control characters).");
    }
    cacheRoot = rawCacheDir;
  } else if (platform === "win32") {
    if (env.LOCALAPPDATA && env.LOCALAPPDATA.trim().length > 0) {
      cacheRoot = pathMod.join(env.LOCALAPPDATA.trim(), "Nullplane", "cache");
    } else {
      cacheRoot = pathMod.join(homeDir, "AppData", "Local", "Nullplane", "cache");
    }
  } else if (env.XDG_CACHE_HOME && env.XDG_CACHE_HOME.trim().length > 0) {
    cacheRoot = pathMod.join(env.XDG_CACHE_HOME.trim(), "nullplane");
  } else {
    cacheRoot = pathMod.join(homeDir, ".cache", "nullplane");
  }

  const cacheDir = pathMod.join(cacheRoot, version);
  const binaryPath = pathMod.join(cacheDir, asset);
  const checksumPath = pathMod.join(cacheDir, `${asset}.sha256`);

  return { cacheRoot, cacheDir, binaryPath, checksumPath };
}

/**
 * Build canonical HTTPS GitHub Release URLs for a validated version tag and asset.
 */
export function buildDownloadUrls(version, asset) {
  validateVersion(version);
  if (typeof asset !== "string" || asset.length === 0 || /[\s/\\]/.test(asset)) {
    throw new Error(`ERROR: Invalid asset name '${String(asset)}'.`);
  }
  const baseUrl = `https://github.com/${RELEASE_REPO}/releases/download/${version}`;
  return {
    binaryUrl: `${baseUrl}/${asset}`,
    checksumsUrl: `${baseUrl}/SHA256SUMS`,
  };
}

/**
 * Constant-time comparison of two 64-char lowercase SHA-256 hex digests.
 */
export function hashesEqual(actualHex, expectedHex) {
  if (!SHA256_HEX_REGEX.test(actualHex) || !SHA256_HEX_REGEX.test(expectedHex)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(actualHex, "utf8"), Buffer.from(expectedHex, "utf8"));
}

/**
 * Compute SHA-256 hex digest of a file on disk using node:crypto.
 */
export function computeFileSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function lstatOrNull(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && typeof err === "object" && err.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

function assertNotSymlink(targetPath, label) {
  const stat = lstatOrNull(targetPath);
  if (stat && stat.isSymbolicLink()) {
    throw new Error(`ERROR: Refusing symlink ${label} '${targetPath}' (fail-closed).`);
  }
}

/**
 * Verify whether a cached binary is present and matches its cached SHA-256 sidecar.
 * Returns { valid: true, sha256 } on verified cache hit, or { valid: false, reason } otherwise.
 */
export async function verifyCachedBinary(binaryPath, checksumPath) {
  const binStat = lstatOrNull(binaryPath);
  if (binStat && binStat.isSymbolicLink()) {
    throw new Error(`ERROR: Refusing symlink cached binary '${binaryPath}' (fail-closed).`);
  }
  const sumStat = lstatOrNull(checksumPath);
  if (sumStat && sumStat.isSymbolicLink()) {
    throw new Error(`ERROR: Refusing symlink cached checksum '${checksumPath}' (fail-closed).`);
  }

  if (!binStat || !sumStat) {
    return { valid: false, reason: "missing" };
  }

  if (!binStat.isFile() || !sumStat.isFile()) {
    return { valid: false, reason: "not-a-file" };
  }

  const expectedHex = readFileSync(checksumPath, "utf8").trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(expectedHex)) {
    return { valid: false, reason: "invalid-sidecar" };
  }

  const actualHex = await computeFileSha256(binaryPath);
  if (!hashesEqual(actualHex, expectedHex)) {
    return { valid: false, reason: "checksum-mismatch", expectedHex, actualHex };
  }

  return { valid: true, sha256: actualHex };
}

/**
 * Perform an HTTPS-only (TLS 1.2+) GET request, following up to MAX_REDIRECTS HTTPS redirects.
 */
function httpsGetStream(urlString, redirectsLeft = MAX_REDIRECTS) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlString);
    } catch {
      reject(new Error(`ERROR: Invalid download URL '${urlString}'.`));
      return;
    }

    if (parsed.protocol !== "https:") {
      reject(new Error(`ERROR: Refusing non-HTTPS URL '${parsed.toString()}' (fail-closed).`));
      return;
    }

    const req = https.get(
      parsed,
      {
        minVersion: "TLSv1.2",
        timeout: REQUEST_TIMEOUT_MS,
        headers: {
          "User-Agent": `nullplane-npm-wrapper/${getPackageVersion()}`,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error(`ERROR: Too many redirects while downloading '${urlString}'.`));
            return;
          }
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed);
          } catch {
            reject(new Error("ERROR: Malformed redirect Location header (fail-closed)."));
            return;
          }
          if (nextUrl.protocol !== "https:") {
            reject(
              new Error(`ERROR: Refusing non-HTTPS redirect '${nextUrl.toString()}' (fail-closed).`),
            );
            return;
          }
          resolve(httpsGetStream(nextUrl.toString(), redirectsLeft - 1));
          return;
        }

        if (status !== 200) {
          res.resume();
          reject(new Error(`ERROR: HTTP ${status} downloading '${parsed.toString()}'.`));
          return;
        }

        resolve(res);
      },
    );

    req.on("timeout", () => {
      req.destroy(new Error(`ERROR: Timed out downloading '${parsed.toString()}'.`));
    });
    req.on("error", reject);
  });
}

async function downloadTextHttps(urlString, maxBytes) {
  const res = await httpsGetStream(urlString);
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    res.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        res.destroy(new Error(`ERROR: Response exceeded maximum size (${maxBytes} bytes).`));
        return;
      }
      chunks.push(chunk);
    });
    res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    res.on("error", reject);
  });
}

async function downloadFileHttpsWithSha256(urlString, destPath, maxBytes) {
  const res = await httpsGetStream(urlString);
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const out = createWriteStream(destPath, { flags: "wx", mode: 0o600 });
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      res.destroy();
      out.destroy();
      reject(err);
    };

    res.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        fail(new Error(`ERROR: Binary download exceeded maximum size (${maxBytes} bytes).`));
        return;
      }
      hash.update(chunk);
    });
    res.on("error", fail);
    out.on("error", fail);
    out.on("finish", () => {
      if (settled) return;
      if (!res.complete) {
        fail(new Error("ERROR: Incomplete HTTPS response stream while downloading binary."));
        return;
      }
      settled = true;
      resolve(hash.digest("hex"));
    });

    res.pipe(out);
  });
}

/**
 * Ensure the verified native Nullplane binary is cached locally and return its path.
 */
async function ensureVerifiedBinary({ version, asset, cacheRoot, cacheDir, binaryPath, checksumPath, binaryUrl, checksumsUrl, platform }) {
  assertNotSymlink(cacheRoot, "cache root directory");
  assertNotSymlink(cacheDir, "cache directory");

  const cached = await verifyCachedBinary(binaryPath, checksumPath);
  if (cached.valid) {
    if (platform !== "win32") {
      chmodSync(binaryPath, 0o755);
    }
    return binaryPath;
  }

  assertNotSymlink(cacheRoot, "cache root directory");
  assertNotSymlink(cacheDir, "cache directory");
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  if (platform !== "win32") {
    chmodSync(cacheDir, 0o700);
  }
  assertNotSymlink(cacheRoot, "cache root directory");
  assertNotSymlink(cacheDir, "cache directory");
  assertNotSymlink(binaryPath, "target binary");
  assertNotSymlink(checksumPath, "target checksum");

  process.stderr.write(`Downloading Nullplane ${version} (${asset})...\n`);
  const sumsText = await downloadTextHttps(checksumsUrl, MAX_CHECKSUMS_BYTES);
  const expectedSha = parseSha256Sums(sumsText, asset);

  const nonce = randomBytes(8).toString("hex");
  const tempBinPath = path.join(cacheDir, `.${asset}.${process.pid}.${nonce}.tmp`);
  const tempSumPath = path.join(cacheDir, `.${asset}.sha256.${process.pid}.${nonce}.tmp`);

  try {
    const actualSha = await downloadFileHttpsWithSha256(binaryUrl, tempBinPath, MAX_BINARY_BYTES);
    if (!hashesEqual(actualSha, expectedSha)) {
      throw new Error(
        `ERROR: SHA-256 checksum mismatch for ${asset}!\n  expected: ${expectedSha}\n  actual  : ${actualSha}`,
      );
    }

    if (platform !== "win32") {
      chmodSync(tempBinPath, 0o755);
    }

    assertNotSymlink(binaryPath, "target binary");
    renameSync(tempBinPath, binaryPath);

    writeFileSync(tempSumPath, `${expectedSha}\n`, { flag: "wx", mode: 0o600 });
    assertNotSymlink(checksumPath, "target checksum");
    renameSync(tempSumPath, checksumPath);

    process.stderr.write(`Verified Nullplane ${version} (SHA-256: ${actualSha})\n`);
    return binaryPath;
  } catch (err) {
    for (const tmp of [tempBinPath, tempSumPath]) {
      try {
        unlinkSync(tmp);
      } catch (unlinkErr) {
        if (!(unlinkErr && typeof unlinkErr === "object" && unlinkErr.code === "ENOENT")) {
          // Best-effort cleanup of temp staging files on error
        }
      }
    }
    throw err;
  }
}

/**
 * Spawn a native binary directly (shell: false), forwarding stdio, signals, and exact exit code.
 */
function execBinary(binaryPath, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(binaryPath, args, {
      stdio: "inherit",
      shell: false,
    });

    const forwardSigint = () => {
      if (!child.killed) child.kill("SIGINT");
    };
    const forwardSigterm = () => {
      if (!child.killed) child.kill("SIGTERM");
    };

    process.on("SIGINT", forwardSigint);
    process.on("SIGTERM", forwardSigterm);

    const detach = () => {
      process.off("SIGINT", forwardSigint);
      process.off("SIGTERM", forwardSigterm);
    };

    child.on("error", (err) => {
      detach();
      reject(new Error(`ERROR: Failed to launch '${binaryPath}': ${err.message}`));
    });

    child.on("close", (code, signal) => {
      detach();
      if (code !== null) {
        resolve(code);
        return;
      }
      const sigNum = signal && os.constants.signals[signal] ? os.constants.signals[signal] : 1;
      resolve(128 + sigNum);
    });
  });
}

/**
 * Main wrapper entrypoint.
 */
export async function main(
  argv = process.argv.slice(2),
  { platform = process.platform, arch = process.arch, env = process.env, homeDir = os.homedir() } = {},
) {
  const version = validateVersion(env.NULLPLANE_VERSION || `v${getPackageVersion()}`);
  const overrideBin = env.NULLPLANE_BIN && env.NULLPLANE_BIN.trim().length > 0 ? env.NULLPLANE_BIN.trim() : null;

  if (argv[0] === "--wrapper-dry-run") {
    const asset = resolvePlatformAsset(platform, arch);
    const cachePaths = resolveCachePaths({ platform, env, homeDir, version, asset });
    const urls = buildDownloadUrls(version, asset);
    const report = {
      version,
      platform,
      arch,
      asset,
      cacheDir: cachePaths.cacheDir,
      binaryPath: cachePaths.binaryPath,
      checksumPath: cachePaths.checksumPath,
      binaryUrl: urls.binaryUrl,
      checksumsUrl: urls.checksumsUrl,
      overrideBin,
    };
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return 0;
  }

  if (overrideBin !== null) {
    if (overrideBin.includes("\0")) {
      throw new Error("ERROR: Invalid NULLPLANE_BIN path (contains NUL byte).");
    }
    let stat;
    try {
      stat = statSync(overrideBin);
    } catch (err) {
      if (err && typeof err === "object" && err.code === "ENOENT") {
        throw new Error(`ERROR: NULLPLANE_BIN does not exist: '${overrideBin}'.`);
      }
      throw err;
    }
    if (!stat.isFile()) {
      throw new Error(`ERROR: NULLPLANE_BIN must point to a regular file: '${overrideBin}'.`);
    }
    return execBinary(overrideBin, argv);
  }

  const asset = resolvePlatformAsset(platform, arch);
  const cachePaths = resolveCachePaths({ platform, env, homeDir, version, asset });
  const urls = buildDownloadUrls(version, asset);

  const binaryPath = await ensureVerifiedBinary({
    version,
    asset,
    cacheRoot: cachePaths.cacheRoot,
    cacheDir: cachePaths.cacheDir,
    binaryPath: cachePaths.binaryPath,
    checksumPath: cachePaths.checksumPath,
    binaryUrl: urls.binaryUrl,
    checksumsUrl: urls.checksumsUrl,
    platform,
  });

  return execBinary(binaryPath, argv);
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return fileURLToPath(import.meta.url) === process.argv[1];
  }
}

if (isEntrypoint()) {
  main()
    .then((exitCode) => {
      process.exitCode = exitCode;
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
