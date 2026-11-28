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
