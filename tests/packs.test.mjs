import test from "node:test";
import assert from "node:assert/strict";
import { loadCountryPack, evaluateVaultPolicy } from "../dist/index.js";

test("defaults to base country pack when country parameter is unspecified", () => {
  const rules = loadCountryPack();
  assert.ok(Array.isArray(rules));
  assert.equal(rules.length, 3);
  assert.equal(rules[0].id, "BASE-NIST-SP80063B-KDF");
});

test("rejects unknown country code with descriptive error", () => {
  assert.throws(
    () => loadCountryPack("zz"),
    /unknown country code: 'zz'/
  );
});

test("loads Canadian regulatory compliance rules from packs/ca/rules.json", () => {
  const rules = loadCountryPack("ca");
  assert.equal(rules.length, 3);
  const ids = rules.map((r) => r.id);
  assert.ok(ids.includes("CA-CCCS-ITSP40111-KDF"));
  assert.ok(ids.includes("CA-CCCS-ITSG33-CHANNEL-ISOLATION"));
  assert.ok(ids.includes("CA-PIPEDA-PRINCIPLE7-SAFEGUARDS"));
});

test("validates Canada CCCS ITSP.40.111 KDF iteration requirement (source: https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-and-protected-b-information-itsp40111)", () => {
  const underFloorConfig = {
    iterations: 100_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(underFloorConfig, "ca");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("CA-CCCS-ITSP40111-KDF") && v.includes("600000"))
  );

  const compliantConfig = {
    ...underFloorConfig,
    iterations: 600_000
  };
  const passResult = evaluateVaultPolicy(compliantConfig, "ca");
  assert.equal(passResult.compliant, true);
  assert.equal(passResult.violations.length, 0);
});

test("validates Canada CCCS ITSG-33 channel isolation rule (source: https://www.cyber.gc.ca/en/guidance/it-security-risk-management-lifecycle-approach-itsg-33)", () => {
  const disallowedChannelConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list", "vault:export"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(disallowedChannelConfig, "ca");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("CA-CCCS-ITSG33-CHANNEL-ISOLATION") && v.includes("vault:export"))
  );
});

test("validates Canada PIPEDA Principle 7 safeguards on secret redaction (source: https://www.priv.gc.ca/en/privacy-topics/privacy-laws-in-canada/the-personal-information-protection-and-electronic-documents-act-pipeda/p_principle/principles/p_principle_7/)", () => {
  const unredactedLogConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: false
  };
  const result = evaluateVaultPolicy(unredactedLogConfig, "ca");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("CA-PIPEDA-PRINCIPLE7-SAFEGUARDS") && v.includes("redaction"))
  );
});

test("loads US regulatory compliance rules from packs/us/rules.json", () => {
  const rules = loadCountryPack("us");
  assert.equal(rules.length, 3);
  const ids = rules.map((r) => r.id);
  assert.ok(ids.includes("US-NIST-SP80063B-KDF"));
  assert.ok(ids.includes("US-CISA-CPG-CHANNEL-ISOLATION"));
  assert.ok(ids.includes("US-FTC-SAFEGUARDS-SECRET-REDACTION"));
});

test("validates US NIST SP 800-63B KDF iteration requirement (source: https://csrc.nist.gov/publications/detail/sp/800-63b/final)", () => {
  const underFloorConfig = {
    iterations: 100_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(underFloorConfig, "us");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("US-NIST-SP80063B-KDF") && v.includes("600000"))
  );

  const compliantConfig = {
    ...underFloorConfig,
    iterations: 600_000
  };
  const passResult = evaluateVaultPolicy(compliantConfig, "us");
  assert.equal(passResult.compliant, true);
  assert.equal(passResult.violations.length, 0);
});

test("validates US CISA CPG channel isolation rule (source: https://www.cisa.gov/cross-sector-cybersecurity-performance-goals)", () => {
  const disallowedChannelConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list", "vault:export"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(disallowedChannelConfig, "us");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("US-CISA-CPG-CHANNEL-ISOLATION") && v.includes("vault:export"))
  );
});

test("validates US FTC Safeguards Rule secret redaction (source: https://www.ftc.gov/business-guidance/privacy-security/safeguards-rule)", () => {
  const unredactedLogConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: false
  };
  const result = evaluateVaultPolicy(unredactedLogConfig, "us");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("US-FTC-SAFEGUARDS-SECRET-REDACTION") && v.includes("redaction"))
  );
});

test("loads New Zealand regulatory compliance rules from packs/nz/rules.json", () => {
  const rules = loadCountryPack("nz");
  assert.equal(rules.length, 3);
  const ids = rules.map((r) => r.id);
  assert.ok(ids.includes("NZ-NCSC-NZISM-KDF"));
  assert.ok(ids.includes("NZ-NCSC-NZISM-CHANNEL-ISOLATION"));
  assert.ok(ids.includes("NZ-PRIVACYACT-IPP5-SAFEGUARDS"));
});

test("validates New Zealand NZISM KDF iteration requirement (source: https://www.ncsc.govt.nz/information-security-manual-nzism/)", () => {
  const underFloorConfig = {
    iterations: 100_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(underFloorConfig, "nz");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("NZ-NCSC-NZISM-KDF") && v.includes("600000"))
  );

  const compliantConfig = {
    ...underFloorConfig,
    iterations: 600_000
  };
  const passResult = evaluateVaultPolicy(compliantConfig, "nz");
  assert.equal(passResult.compliant, true);
  assert.equal(passResult.violations.length, 0);
});

test("validates New Zealand NZISM channel isolation rule (source: https://www.ncsc.govt.nz/information-security-manual-nzism/)", () => {
  const disallowedChannelConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list", "vault:export"],
    requireFrameZero: true,
    redactSensitiveLogs: true
  };
  const result = evaluateVaultPolicy(disallowedChannelConfig, "nz");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("NZ-NCSC-NZISM-CHANNEL-ISOLATION") && v.includes("vault:export"))
  );
});

test("validates New Zealand Privacy Act 2020 IPP 5 safeguards on secret redaction (source: https://www.privacy.org.nz/privacy-act-2020/privacy-principles/5/)", () => {
  const unredactedLogConfig = {
    iterations: 600_000,
    algorithm: "pbkdf2-sha256",
    allowedChannels: ["vault:unlock", "vault:list"],
    requireFrameZero: true,
    redactSensitiveLogs: false
  };
  const result = evaluateVaultPolicy(unredactedLogConfig, "nz");
  assert.equal(result.compliant, false);
  assert.ok(
    result.violations.some((v) => v.includes("NZ-PRIVACYACT-IPP5-SAFEGUARDS") && v.includes("redaction"))
  );
});

