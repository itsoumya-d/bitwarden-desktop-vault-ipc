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
export declare class DepositoryAccessBroker {
    private readonly store;
    private readonly audit;
    registerEntry(entry: DepositionRecord): {
        ok: boolean;
        reason?: string;
    };
    getEntry(accessionId: string): DataAccessResponse;
    verifyManifest(accessionId: string, rawContent: Buffer | string): ManifestVerificationResult;
    queryEntries(filter: {
        minResolution?: number;
        maxResolution?: number;
        status?: DepositionStatus;
    }): DepositionRecord[];
    getAuditLog(): ArchiveAccessLog[];
    private logAudit;
}
