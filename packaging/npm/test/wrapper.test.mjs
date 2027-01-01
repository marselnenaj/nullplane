import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildDownloadUrls,
  parseSha256Sums,
  resolveCachePaths,
  resolvePlatformAsset,
  validateVersion,
  verifyCachedBinary,
} from "../bin/nullplane.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WRAPPER_BIN = path.resolve(__dirname, "../bin/nullplane.mjs");
const PKG_JSON_PATH = path.resolve(__dirname, "../package.json");

test("package.json declares zero external npm dependencies", () => {
  const pkg = JSON.parse(readFileSync(PKG_JSON_PATH, "utf8"));
  assert.equal(pkg.name, "nullplane");
  assert.equal(pkg.license, "Apache-2.0");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.bin.nullplane, "bin/nullplane.mjs");
  assert.equal(pkg.engines.node, ">=18");
});

test("resolvePlatformAsset maps all 5 supported OS/arch targets and fails closed otherwise", () => {
  assert.equal(resolvePlatformAsset("linux", "x64"), "nullplane-linux-x86_64-musl");
  assert.equal(resolvePlatformAsset("linux", "arm64"), "nullplane-linux-aarch64-musl");
  assert.equal(resolvePlatformAsset("darwin", "arm64"), "nullplane-darwin-arm64");
  assert.equal(resolvePlatformAsset("darwin", "x64"), "nullplane-darwin-x86_64");
  assert.equal(resolvePlatformAsset("win32", "x64"), "nullplane-windows-x86_64.exe");

  assert.throws(() => resolvePlatformAsset("win32", "arm64"), /Unsupported Windows architecture/);
  assert.throws(() => resolvePlatformAsset("linux", "ia32"), /Unsupported Linux architecture/);
  assert.throws(() => resolvePlatformAsset("darwin", "ia32"), /Unsupported macOS architecture/);
  assert.throws(() => resolvePlatformAsset("freebsd", "x64"), /Unsupported platform/);
});

test("validateVersion enforces strict release tag regex", () => {
  assert.equal(validateVersion("v0.9.0"), "v0.9.0");
  assert.equal(validateVersion("v1.2.3-rc.1"), "v1.2.3-rc.1");
  assert.throws(() => validateVersion("0.9.0"), /Invalid release tag/);
  assert.throws(() => validateVersion("v0.9.0\n"), /Invalid release tag/);
  assert.throws(() => validateVersion("../v0.9.0"), /Invalid release tag/);
  assert.throws(() => validateVersion("v0.9.0/evil"), /Invalid release tag/);
});

test("parseSha256Sums matches exact asset and rejects tampered, missing, or duplicate digests", () => {
  const linuxHash = "a".repeat(64);
  const macHash = "b".repeat(64);
  const winHash = "C".repeat(64);
  const manifest = [
    `${linuxHash}  nullplane-linux-x86_64-musl`,
    `${macHash} *nullplane-darwin-arm64`,
    `${winHash}  nullplane-windows-x86_64.exe\r`,
  ].join("\n");

  assert.equal(parseSha256Sums(manifest, "nullplane-linux-x86_64-musl"), linuxHash);
  assert.equal(parseSha256Sums(manifest, "nullplane-darwin-arm64"), macHash);
  assert.equal(parseSha256Sums(manifest, "nullplane-windows-x86_64.exe"), "c".repeat(64));

  // Missing asset fails closed
  assert.throws(() => parseSha256Sums(manifest, "nullplane-darwin-x86_64"), /Expected exactly 1 valid SHA-256 entry/);

  // Short/corrupted hex digest fails closed
  const badDigestManifest = `${"a".repeat(63)}  nullplane-linux-x86_64-musl\n`;
  assert.throws(() => parseSha256Sums(badDigestManifest, "nullplane-linux-x86_64-musl"), /Expected exactly 1/);

  // Path traversal in manifest filename is ignored and fails closed
  const traversalManifest = `${linuxHash}  ../nullplane-linux-x86_64-musl\n`;
  assert.throws(() => parseSha256Sums(traversalManifest, "nullplane-linux-x86_64-musl"), /Expected exactly 1/);

  // Duplicate entries for the same asset fail closed
  const dupManifest = [
    `${"a".repeat(64)}  nullplane-linux-x86_64-musl`,
    `${"d".repeat(64)}  nullplane-linux-x86_64-musl`,
  ].join("\n");
  assert.throws(() => parseSha256Sums(dupManifest, "nullplane-linux-x86_64-musl"), /found 2/);
});

test("resolveCachePaths and buildDownloadUrls produce platform-appropriate paths and HTTPS URLs", () => {
  const unixPaths = resolveCachePaths({
    platform: "linux",
    env: {},
    homeDir: "/home/alice",
    version: "v0.9.0",
    asset: "nullplane-linux-x86_64-musl",
  });
  assert.equal(unixPaths.binaryPath, "/home/alice/.cache/nullplane/v0.9.0/nullplane-linux-x86_64-musl");
  assert.equal(unixPaths.checksumPath, "/home/alice/.cache/nullplane/v0.9.0/nullplane-linux-x86_64-musl.sha256");

  const winPaths = resolveCachePaths({
    platform: "win32",
    env: { LOCALAPPDATA: "C:\\Users\\Alice\\AppData\\Local" },
    homeDir: "C:\\Users\\Alice",
    version: "v0.9.0",
    asset: "nullplane-windows-x86_64.exe",
  });
  assert.equal(
    winPaths.binaryPath,
    "C:\\Users\\Alice\\AppData\\Local\\Nullplane\\cache\\v0.9.0\\nullplane-windows-x86_64.exe",
  );

  const urls = buildDownloadUrls("v0.9.0", "nullplane-windows-x86_64.exe");
  assert.equal(
    urls.binaryUrl,
    "https://github.com/marselnenaj/nullplane/releases/download/v0.9.0/nullplane-windows-x86_64.exe",
  );
  assert.equal(
    urls.checksumsUrl,
    "https://github.com/marselnenaj/nullplane/releases/download/v0.9.0/SHA256SUMS",
  );
});

test("verifyCachedBinary accepts matching SHA-256 and rejects tampered cache", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "nullplane-npm-test-"));
  try {
    const binPath = path.join(tmpDir, "nullplane-test-bin");
    const sumPath = path.join(tmpDir, "nullplane-test-bin.sha256");
    const payload = Buffer.from("nullplane-verified-binary-bytes");
    const digest = createHash("sha256").update(payload).digest("hex");

    writeFileSync(binPath, payload);
    writeFileSync(sumPath, `${digest}\n`, "utf8");

    const ok = await verifyCachedBinary(binPath, sumPath);
    assert.equal(ok.valid, true);
    assert.equal(ok.sha256, digest);

    // Tamper with cached binary bytes
    writeFileSync(binPath, Buffer.from("nullplane-tampered-binary-bytes"));
    const tampered = await verifyCachedBinary(binPath, sumPath);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, "checksum-mismatch");

    // Corrupt sidecar checksum
    writeFileSync(sumPath, "not-a-sha256\n", "utf8");
    const badSidecar = await verifyCachedBinary(binPath, sumPath);
    assert.equal(badSidecar.valid, false);
    assert.equal(badSidecar.reason, "invalid-sidecar");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("--wrapper-dry-run exits 0 and emits valid JSON without network calls", () => {
  const result = spawnSync(process.execPath, [WRAPPER_BIN, "--wrapper-dry-run"], {
    encoding: "utf8",
    env: {
      ...process.env,
      NULLPLANE_VERSION: "v0.9.0",
    },
  });

  assert.equal(result.status, 0, `stderr: ${result.stderr}`);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.version, "v0.9.0");
  assert.equal(parsed.platform, process.platform);
  assert.equal(parsed.arch, process.arch);
  assert.ok(parsed.asset.startsWith("nullplane-"));
  assert.ok(parsed.binaryUrl.startsWith("https://github.com/marselnenaj/nullplane/releases/download/v0.9.0/"));
  assert.equal(
    parsed.checksumsUrl,
    "https://github.com/marselnenaj/nullplane/releases/download/v0.9.0/SHA256SUMS",
  );
  assert.ok(parsed.binaryPath.endsWith(parsed.asset));
});

test("NULLPLANE_BIN override forwards arguments, stdout, and exact non-zero exit code", () => {
  // Use process.execPath (native executable on Linux, macOS, and Windows) to verify arg + exit forwarding.
  const script = "process.stdout.write(JSON.stringify(process.argv.slice(1))); process.exit(42);";
  const result = spawnSync(
    process.execPath,
    [WRAPPER_BIN, "-e", script, "--", "scan", "--format", "json"],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        NULLPLANE_BIN: process.execPath,
      },
    },
  );

  assert.equal(result.status, 42, `stderr: ${result.stderr}`);
  assert.deepEqual(JSON.parse(result.stdout), ["scan", "--format", "json"]);
});

test("NULLPLANE_BIN executes standalone mock executable on Unix", { skip: process.platform === "win32" }, () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "nullplane-mock-bin-"));
  try {
    const mockPath = path.join(tmpDir, "nullplane-mock");
    writeFileSync(
      mockPath,
      `#!${process.execPath}\nprocess.stdout.write(JSON.stringify({ args: process.argv.slice(2) }));\nprocess.exit(7);\n`,
      "utf8",
    );
    chmodSync(mockPath, 0o755);

    const result = spawnSync(process.execPath, [WRAPPER_BIN, "run", "--dry-run", "--", "echo", "ok"], {
      encoding: "utf8",
      env: {
        ...process.env,
        NULLPLANE_BIN: mockPath,
      },
    });

    assert.equal(result.status, 7, `stderr: ${result.stderr}`);
    assert.deepEqual(JSON.parse(result.stdout), { args: ["run", "--dry-run", "--", "echo", "ok"] });
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("wrapper hardening rejects dangling symlinks, control-char cache dirs, and non-file NULLPLANE_BIN", async () => {
  // 1. NULLPLANE_CACHE_DIR rejects NUL / control chars
  assert.throws(
    () =>
      resolveCachePaths({
        platform: "linux",
        env: { NULLPLANE_CACHE_DIR: "/tmp/bad\x00dir" },
        homeDir: "/home/alice",
        version: "v0.9.0",
        asset: "nullplane-linux-x86_64-musl",
      }),
    /Invalid NULLPLANE_CACHE_DIR/,
  );
  assert.throws(
    () =>
      resolveCachePaths({
        platform: "linux",
        env: { NULLPLANE_CACHE_DIR: "/tmp/bad\ndir" },
        homeDir: "/home/alice",
        version: "v0.9.0",
        asset: "nullplane-linux-x86_64-musl",
      }),
    /Invalid NULLPLANE_CACHE_DIR/,
  );

  // 2. NULLPLANE_BIN pointing to a directory fails closed
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "nullplane-npm-hardening-"));
  try {
    const dirRes = spawnSync(process.execPath, [WRAPPER_BIN, "--version"], {
      encoding: "utf8",
      env: { ...process.env, NULLPLANE_BIN: tmpDir },
    });
    assert.equal(dirRes.status, 1);
    assert.match(dirRes.stderr, /must point to a regular file/);

    // 3. Dangling symlink for cached binary or checksum MUST be rejected by verifyCachedBinary (Unix)
    if (process.platform !== "win32") {
      const danglingBin = path.join(tmpDir, "dangling-bin");
      const sumPath = path.join(tmpDir, "dangling-bin.sha256");
      symlinkSync(path.join(tmpDir, "nonexistent-target"), danglingBin);
      await assert.rejects(
        () => verifyCachedBinary(danglingBin, sumPath),
        /Refusing symlink cached binary/,
      );
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
