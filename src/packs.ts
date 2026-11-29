import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

export interface VaultRule {
  id: string;
  what_it_decides: string;
  values: Record<string, unknown>;
  source_url: string;
  checked_on: string;
}

export type CountryCode = "base" | "ca" | "us" | "nz";

export interface VaultPolicyConfig {
  iterations: number;
  algorithm: string;
  allowedChannels: string[];
  requireFrameZero: boolean;
  redactSensitiveLogs: boolean;
}

export interface PolicyEvaluationResult {
  compliant: boolean;
  country: string;
  violations: string[];
  rulesEvaluated: number;
}

export interface FreshnessWarning {
  country: string;
  sourceUrl: string;
  ruleId?: string;
  ruleCheckedOn: string;
  sourceLastUpdated: string;
  message: string;
}

export interface FreshnessReport {
  stale: boolean;
  country: string;
  warnings: FreshnessWarning[];
  lastChecked?: string;
}

const SUPPORTED_COUNTRIES: Record<string, CountryCode> = {
  base: "base",
  default: "base",
  us: "us",
  usa: "us",
  "united states": "us",
  ca: "ca",
  canada: "ca",
  nz: "nz",
  "new zealand": "nz"
};

function getProjectRoot(): string {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const candidateRoot = resolve(currentDir, "..");
  if (existsSync(resolve(candidateRoot, "packs")) || existsSync(resolve(candidateRoot, "watch"))) {
    return candidateRoot;
  }
  return process.cwd();
}

export function loadCountryPack(country = "base"): VaultRule[] {
  const normalized = country.trim().toLowerCase();
  const matched = SUPPORTED_COUNTRIES[normalized];
  if (!matched) {
    throw new Error(`unknown country code: '${country}'. Supported: base, ca, us, nz`);
  }

  const root = getProjectRoot();
  const packPath = resolve(root, "packs", matched, "rules.json");
  if (!existsSync(packPath)) {
    throw new Error(`country pack rules file missing at: ${packPath}`);
  }

  const content = readFileSync(packPath, "utf-8");
  return JSON.parse(content) as VaultRule[];
}

export function evaluateVaultPolicy(config: VaultPolicyConfig, country = "base"): PolicyEvaluationResult {
  const rules = loadCountryPack(country);
  const violations: string[] = [];

  for (const rule of rules) {
    if (rule.values.min_kdf_iterations !== undefined) {
      const min = Number(rule.values.min_kdf_iterations);
      if (config.iterations < min) {
        violations.push(
          `[${rule.id}] KDF iterations (${config.iterations}) below required floor of ${min}`
        );
      }
    }

    if (rule.values.algorithm !== undefined) {
      const expectedAlgo = String(rule.values.algorithm);
      if (config.algorithm.toLowerCase() !== expectedAlgo.toLowerCase()) {
        violations.push(
          `[${rule.id}] KDF algorithm '${config.algorithm}' does not match mandated '${expectedAlgo}'`
        );
      }
    }

    if (rule.values.require_frame_zero && !config.requireFrameZero) {
      violations.push(
        `[${rule.id}] IPC security policy requires top-frame renderer isolation (frameId === 0)`
      );
    }

    if (rule.values.mandatory_audit_logging && !config.redactSensitiveLogs) {
      violations.push(
        `[${rule.id}] Safeguards policy mandates sensitive secret redaction before log emission`
      );
    }

    if (Array.isArray(rule.values.disallowed_channels)) {
      for (const channel of rule.values.disallowed_channels) {
        if (config.allowedChannels.includes(channel)) {
          violations.push(
            `[${rule.id}] Channel '${channel}' is restricted and cannot be exposed on desktop IPC`
          );
        }
      }
    }
  }

  return {
    compliant: violations.length === 0,
    country: country.trim().toLowerCase(),
    violations,
    rulesEvaluated: rules.length
  };
}

export function checkSourceFreshness(country = "base"): FreshnessReport {
  const normalized = country.trim().toLowerCase();
  const matched = SUPPORTED_COUNTRIES[normalized] ?? "base";
  const root = getProjectRoot();
  const latestPath = resolve(root, "watch", "latest.json");

  if (!existsSync(latestPath)) {
    return {
      stale: false,
      country: matched,
      warnings: []
    };
  }

  let latestData: Record<
    string,
    { last_checked?: string; sources?: Record<string, { last_updated?: string; hash?: string }> }
  > = {};

  try {
    const raw = readFileSync(latestPath, "utf-8");
    latestData = JSON.parse(raw);
  } catch {
    return {
      stale: false,
      country: matched,
      warnings: []
    };
  }

  const countryInfo = latestData[matched];
  if (!countryInfo || !countryInfo.sources) {
    return {
      stale: false,
      country: matched,
      warnings: [],
      lastChecked: countryInfo?.last_checked
    };
  }

  let rules: VaultRule[] = [];
  try {
    rules = loadCountryPack(matched);
  } catch {
    rules = [];
  }

  const warnings: FreshnessWarning[] = [];

  for (const rule of rules) {
    const sourceUrl = rule.source_url;
    if (!sourceUrl) continue;
    const sourceEntry = countryInfo.sources[sourceUrl];
    if (sourceEntry && sourceEntry.last_updated) {
      if (sourceEntry.last_updated > rule.checked_on) {
        warnings.push({
          country: matched,
          sourceUrl,
          ruleId: rule.id,
          ruleCheckedOn: rule.checked_on,
          sourceLastUpdated: sourceEntry.last_updated,
          message: `Rule [${rule.id}] was verified on ${rule.checked_on}, but upstream source updated on ${sourceEntry.last_updated}. Review recommended.`
        });
      }
    }
  }

  return {
    stale: warnings.length > 0,
    country: matched,
    warnings,
    lastChecked: countryInfo.last_checked
  };
}
