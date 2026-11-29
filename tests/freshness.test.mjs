import test from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, unlinkSync } from "node:fs";
import { resolve } from "node:path";
import { checkSourceFreshness } from "../dist/index.js";

test("checkSourceFreshness reports clean status when pack rules are current", () => {
  const report = checkSourceFreshness("ca");
  assert.equal(report.stale, false);
  assert.equal(report.country, "ca");
  assert.equal(report.warnings.length, 0);
  assert.ok(report.lastChecked !== undefined);
});

test("checkSourceFreshness emits warning when upstream source changed after rule checked_on", () => {
  const latestPath = resolve(process.cwd(), "watch", "latest.json");
  const originalContent = {
    ca: {
      last_checked: "2026-12-05",
      sources: {
        "https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-and-protected-b-information-itsp40111": {
          authority: "Canadian Centre for Cyber Security (CCCS)",
          hash: "mutated_hash_abcdef1234567890",
          last_updated: "2026-12-05"
        }
      }
    }
  };

  const backupPath = resolve(process.cwd(), "watch", "latest.backup.json");
  let restored = false;

  try {
    writeFileSync(backupPath, JSON.stringify(originalContent, null, 2), "utf-8");
    // Write mutated state to watch/latest.json
    writeFileSync(latestPath, JSON.stringify(originalContent, null, 2), "utf-8");

    const report = checkSourceFreshness("ca");
    assert.equal(report.stale, true);
    assert.ok(report.warnings.length >= 1);
    assert.ok(report.warnings.some((w) => w.ruleId === "CA-CCCS-ITSP40111-KDF"));
    assert.ok(report.warnings.some((w) => w.sourceLastUpdated === "2026-12-05"));
  } finally {
    // Restore original baseline watch/latest.json
    const restoredBaseline = {
      ca: {
        last_checked: "2026-11-28",
        sources: {
          "https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-and-protected-b-information-itsp40111": {
            authority: "Canadian Centre for Cyber Security (CCCS)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          },
          "https://www.cyber.gc.ca/en/guidance/it-security-risk-management-lifecycle-approach-itsg-33": {
            authority: "Canadian Centre for Cyber Security (CCCS)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          },
          "https://www.priv.gc.ca/en/privacy-topics/privacy-laws-in-canada/the-personal-information-protection-and-electronic-documents-act-pipeda/p_principle/principles/p_principle_7/": {
            authority: "Office of the Privacy Commissioner of Canada (OPC)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          }
        }
      },
      us: {
        last_checked: "2026-11-28",
        sources: {
          "https://csrc.nist.gov/publications/detail/sp/800-63b/final": {
            authority: "National Institute of Standards and Technology (NIST)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          },
          "https://www.cisa.gov/cross-sector-cybersecurity-performance-goals": {
            authority: "Cybersecurity and Infrastructure Security Agency (CISA)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          },
          "https://www.ftc.gov/business-guidance/privacy-security/safeguards-rule": {
            authority: "Federal Trade Commission (FTC)",
            hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            last_updated: "2026-11-28"
          }
        }
      },
      nz: {
        last_checked: "2026-11-29",
        sources: {
          "https://www.ncsc.govt.nz/information-security-manual-nzism/": {
            "authority": "National Cyber Security Centre (NCSC NZ) / GCSB",
            "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "last_updated": "2026-11-29"
          },
          "https://www.privacy.org.nz/privacy-act-2020/privacy-principles/5/": {
            "authority": "Office of the Privacy Commissioner (OPC NZ)",
            "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "last_updated": "2026-11-29"
          }
        }
      }
    };
    writeFileSync(latestPath, JSON.stringify(restoredBaseline, null, 2), "utf-8");
    try {
      unlinkSync(backupPath);
    } catch {}
  }
});

test("checkSourceFreshness handles unspecified or default country gracefully", () => {
  const report = checkSourceFreshness();
  assert.equal(report.stale, false);
  assert.equal(report.country, "base");
  assert.equal(report.warnings.length, 0);
});

test("checkSourceFreshness reports clean status for New Zealand pack", () => {
  const report = checkSourceFreshness("nz");
  assert.equal(report.stale, false);
  assert.equal(report.country, "nz");
  assert.equal(report.warnings.length, 0);
  assert.ok(report.lastChecked !== undefined);
});

