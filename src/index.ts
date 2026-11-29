export { deriveMasterKey, stretchMasterKey, encryptItem, decryptItem } from "./kdf.js";
export { DesktopIpcBroker, redactForLog } from "./ipc.js";
export { parseAutotype, autotypePreview } from "./autotype.js";
export {
  loadCountryPack,
  evaluateVaultPolicy,
  checkSourceFreshness,
  type VaultRule,
  type CountryCode,
  type VaultPolicyConfig,
  type PolicyEvaluationResult,
  type FreshnessWarning,
  type FreshnessReport
} from "./packs.js";
export {
  DepositoryAccessBroker,
  type DepositionStatus,
  type DepositionRecord,
  type ManifestVerificationResult,
  type DataAccessResponse,
  type ArchiveAccessLog,
} from "./depository-access.js";
