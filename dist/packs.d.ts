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
export declare function loadCountryPack(country?: string): VaultRule[];
export declare function evaluateVaultPolicy(config: VaultPolicyConfig, country?: string): PolicyEvaluationResult;
export declare function checkSourceFreshness(country?: string): FreshnessReport;
