import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("scripts/watch.py creates dated change record when fixture content changes", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "watch-test-"));
  const fixturePath = join(tempDir, "sample_guidance.html");
  const sourcesPath = join(tempDir, "sources.lock.json");
  const watchDir = join(tempDir, "watch");

  try {
    writeFileSync(
      fixturePath,
      "<html><body><h1>CCCS ITSP.40.111 Initial Baseline</h1><p>Guidance text v1.</p></body></html>",
      "utf-8"
    );

    const sourcesConfig = {
      ca: [
        {
          source_url: `file://${fixturePath}`,
          authority: "Canadian Centre for Cyber Security (CCCS)",
          retrieved_at: "2026-11-28"
        }
      ]
    };
    writeFileSync(sourcesPath, JSON.stringify(sourcesConfig, null, 2), "utf-8");

    // Cycle 1: establish baseline hash
    execFileSync("python3", ["scripts/watch.py", "--sources", sourcesPath, "--watch-dir", watchDir, "--date", "2026-11-28"]);

    const latestJsonPath = join(watchDir, "latest.json");
    assert.ok(existsSync(latestJsonPath), "watch/latest.json should exist after initial cycle");
    const baselineLatest = JSON.parse(readFileSync(latestJsonPath, "utf-8"));
    const initialHash = baselineLatest.ca.sources[`file://${fixturePath}`].hash;
    assert.ok(initialHash && initialHash.length === 64, "Initial SHA-256 hash must be recorded");

    // Cycle 2: mutate fixture HTML to trigger diff detection
    writeFileSync(
      fixturePath,
      "<html><body><h1>CCCS ITSP.40.111 Revised Guidance</h1><p>Guidance text v2 with updated controls.</p></body></html>",
      "utf-8"
    );

    execFileSync("python3", ["scripts/watch.py", "--sources", sourcesPath, "--watch-dir", watchDir, "--date", "2026-11-29"]);

    const datedChangePath = join(watchDir, "ca", "2026-11-29.json");
    assert.ok(existsSync(datedChangePath), "Dated diff json should be created when source hash changes");

    const changeRecord = JSON.parse(readFileSync(datedChangePath, "utf-8"));
    assert.equal(changeRecord.source_url, `file://${fixturePath}`);
    assert.equal(changeRecord.old_hash, initialHash);
    assert.notEqual(changeRecord.new_hash, initialHash);
    assert.equal(changeRecord.detected_at, "2026-11-29");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("scripts/watch.py produces no diff files when fixture hashes match", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "watch-noop-"));
  const fixturePath = join(tempDir, "stable_guidance.html");
  const sourcesPath = join(tempDir, "sources.lock.json");
  const watchDir = join(tempDir, "watch");

  try {
    writeFileSync(
      fixturePath,
      "<html><body><h1>NIST SP 800-63B Stable</h1><p>Unchanged standard.</p></body></html>",
      "utf-8"
    );

    const sourcesConfig = {
      us: [
        {
          source_url: `file://${fixturePath}`,
          authority: "National Institute of Standards and Technology (NIST)",
          retrieved_at: "2026-11-28"
        }
      ]
    };
    writeFileSync(sourcesPath, JSON.stringify(sourcesConfig, null, 2), "utf-8");

    // Cycle 1: baseline
    execFileSync("python3", ["scripts/watch.py", "--sources", sourcesPath, "--watch-dir", watchDir, "--date", "2026-11-28"]);

    // Cycle 2: identical content, next day
    execFileSync("python3", ["scripts/watch.py", "--sources", sourcesPath, "--watch-dir", watchDir, "--date", "2026-11-29"]);

    const datedChangePath = join(watchDir, "us", "2026-11-29.json");
    assert.equal(existsSync(datedChangePath), false, "No dated change record should be generated for unchanged source");
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("scripts/watch.py handles network timeout/HTTP error gracefully without exit failure", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "watch-err-"));
  const sourcesPath = join(tempDir, "sources.lock.json");
  const watchDir = join(tempDir, "watch");

  try {
    const unreachableConfig = {
      ca: [
        {
          source_url: "http://127.0.0.1:54321/unreachable-endpoint",
          authority: "Mock Regulator",
          retrieved_at: "2026-11-28"
        }
      ]
    };
    writeFileSync(sourcesPath, JSON.stringify(unreachableConfig, null, 2), "utf-8");

    // Script must exit 0 and not throw
    const output = execFileSync("python3", ["scripts/watch.py", "--sources", sourcesPath, "--watch-dir", watchDir], {
      encoding: "utf-8"
    });
    assert.ok(output.includes("Could not fetch") || output.includes("0 source change(s) detected"));
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
