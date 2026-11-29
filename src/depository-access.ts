import { createHash, randomUUID } from "node:crypto";

export type DepositionStatus = "HOLD" | "REL" | "OBS";

export interface DepositionRecord {
  accessionId: string;
  title: string;
  depositionDate: string;
  resolutionAngstroms: number | null;
  checksumSha256: string;
  fileSizeBytes: number;
  status: DepositionStatus;
}

export interface ManifestVerificationResult {
  valid: boolean;
  accessionId: string;
  matchedChecksum: boolean;
  calculatedSha256: string;
  errors: string[];
}

export interface DataAccessResponse {
  ok: boolean;
  data?: DepositionRecord;
  reason?: string;
  sanitizedAt: string;
}

export interface ArchiveAccessLog {
  id: string;
  accessionId: string;
  action: "GET" | "REGISTER" | "VERIFY" | "QUERY";
  success: boolean;
  timestamp: string;
}

const ACCESSION_REGEX = /^(?:EMD-\d{4,6}|PDB-[0-9A-Z]{4}|DEP-\d{5,8})$/;

export class DepositoryAccessBroker {
  private readonly store = new Map<string, DepositionRecord>();
  private readonly audit: ArchiveAccessLog[] = [];

  registerEntry(entry: DepositionRecord): { ok: boolean; reason?: string } {
    if (!entry || typeof entry !== "object") {
      this.logAudit("UNKNOWN", "REGISTER", false);
      return { ok: false, reason: "Invalid entry: object expected" };
    }

    if (!entry.accessionId || !ACCESSION_REGEX.test(entry.accessionId)) {
      this.logAudit(entry?.accessionId || "UNKNOWN", "REGISTER", false);
      return { ok: false, reason: `Malformed accessionId '${entry?.accessionId}'. Expected format: EMD-XXXX, PDB-XXXX, or DEP-XXXXX` };
    }

    if (!entry.title || typeof entry.title !== "string" || entry.title.trim() === "") {
      this.logAudit(entry.accessionId, "REGISTER", false);
      return { ok: false, reason: "Title must be a non-empty string" };
    }

    if (!entry.checksumSha256 || !/^[a-f0-9]{64}$/i.test(entry.checksumSha256)) {
      this.logAudit(entry.accessionId, "REGISTER", false);
      return { ok: false, reason: "checksumSha256 must be a 64-character hex string" };
    }

    if (entry.resolutionAngstroms !== null) {
      if (typeof entry.resolutionAngstroms !== "number" || isNaN(entry.resolutionAngstroms) || entry.resolutionAngstroms <= 0) {
        this.logAudit(entry.accessionId, "REGISTER", false);
        return { ok: false, reason: "resolutionAngstroms must be a positive number or null" };
      }
    }

    // Immutable clone
    const record: DepositionRecord = {
      ...entry,
      title: entry.title.trim(),
      checksumSha256: entry.checksumSha256.toLowerCase(),
    };

    this.store.set(entry.accessionId, record);
    this.logAudit(entry.accessionId, "REGISTER", true);
    return { ok: true };
  }

  getEntry(accessionId: string): DataAccessResponse {
    const ts = new Date().toISOString();
    if (!accessionId || typeof accessionId !== "string" || !ACCESSION_REGEX.test(accessionId)) {
      this.logAudit(accessionId || "UNKNOWN", "GET", false);
      return { ok: false, reason: "Invalid or malformed accessionId", sanitizedAt: ts };
    }

    const item = this.store.get(accessionId);
    if (!item) {
      this.logAudit(accessionId, "GET", false);
      return { ok: false, reason: `Entry '${accessionId}' not found in depository`, sanitizedAt: ts };
    }

    this.logAudit(accessionId, "GET", true);
    return {
      ok: true,
      data: { ...item },
      sanitizedAt: ts,
    };
  }

  verifyManifest(accessionId: string, rawContent: Buffer | string): ManifestVerificationResult {
    const errors: string[] = [];
    if (!accessionId || !ACCESSION_REGEX.test(accessionId)) {
      this.logAudit(accessionId || "UNKNOWN", "VERIFY", false);
      return {
        valid: false,
        accessionId: accessionId || "UNKNOWN",
        matchedChecksum: false,
        calculatedSha256: "",
        errors: ["Invalid accession identifier format"],
      };
    }

    const item = this.store.get(accessionId);
    if (!item) {
      this.logAudit(accessionId, "VERIFY", false);
      return {
        valid: false,
        accessionId,
        matchedChecksum: false,
        calculatedSha256: "",
        errors: [`Accession '${accessionId}' is not registered`],
      };
    }

    if (rawContent === undefined || rawContent === null) {
      this.logAudit(accessionId, "VERIFY", false);
      return {
        valid: false,
        accessionId,
        matchedChecksum: false,
        calculatedSha256: "",
        errors: ["Payload content is null or undefined"],
      };
    }

    const calculatedSha256 = createHash("sha256").update(rawContent).digest("hex");
    const matchedChecksum = calculatedSha256.toLowerCase() === item.checksumSha256.toLowerCase();

    if (!matchedChecksum) {
      errors.push(`Checksum mismatch: expected '${item.checksumSha256}', calculated '${calculatedSha256}'`);
    }

    const valid = matchedChecksum && errors.length === 0;
    this.logAudit(accessionId, "VERIFY", valid);

    return {
      valid,
      accessionId,
      matchedChecksum,
      calculatedSha256,
      errors,
    };
  }

  queryEntries(filter: { minResolution?: number; maxResolution?: number; status?: DepositionStatus }): DepositionRecord[] {
    this.logAudit("ALL", "QUERY", true);
    const results: DepositionRecord[] = [];

    for (const entry of this.store.values()) {
      if (filter.status && entry.status !== filter.status) {
        continue;
      }

      if (filter.minResolution !== undefined) {
        if (entry.resolutionAngstroms === null || entry.resolutionAngstroms < filter.minResolution) {
          continue;
        }
      }

      if (filter.maxResolution !== undefined) {
        if (entry.resolutionAngstroms === null || entry.resolutionAngstroms > filter.maxResolution) {
          continue;
        }
      }

      results.push({ ...entry });
    }

    return results;
  }

  getAuditLog(): ArchiveAccessLog[] {
    return [...this.audit];
  }

  private logAudit(accessionId: string, action: ArchiveAccessLog["action"], success: boolean): void {
    this.audit.push({
      id: randomUUID(),
      accessionId,
      action,
      success,
      timestamp: new Date().toISOString(),
    });
  }
}
