# bitwarden-desktop-vault-ipc

Reference implementation of the security boundary between an Electron renderer and a password-manager desktop main process. It mirrors Bitwarden's desktop concerns: master-key derivation, vault item encryption, secure IPC authorization, replay protection, audit logging, autotype sequences and redaction.

## Stack

- TypeScript 5 / Node.js 22
- AES-256-GCM, PBKDF2-SHA256, HKDF
- Zero-knowledge vault model
- Node test runner and GitHub Actions CI

## Run

```bash
npm install
npm test
```

## Security properties

- 600k PBKDF2-SHA256 iterations in production, with a hard 100k floor.
- 32-byte master key stretched with HKDF before item encryption.
- Fresh 96-bit IV for every item; authentication tags verified on decrypt.
- IPC allowlist, trusted-origin and top-frame checks, one-time request IDs.
- Secret-key redaction before any log sink.
- Autotype parser validates every field before emitting keystrokes.

## Country Packs & Regulatory Profiles

Desktop vault deployments evaluate local statutory and regulator compliance policies via declarative country packs.

| Country Code | Jurisdiction | Standard / Regulator | Key Controls Enforced |
| :--- | :--- | :--- | :--- |
| `base` (default) | International | NIST SP 800-63B / Bitwarden Baseline | 100k PBKDF2 floor, AES-256-GCM, Frame 0 isolation |
| `ca` | Canada | CCCS ITSP.40.111, CCCS ITSG-33, PIPEDA Principle 7 | 600k PBKDF2 floor, Protected B channel isolation, mandatory secret redaction |
| `us` | United States | NIST SP 800-63B, CISA CPG, FTC Safeguards (16 CFR 314) | 600k PBKDF2 floor, IPC channel isolation, mandatory secret redaction |
| `nz` | New Zealand | NCSC NZISM Ch 17 & Sec 16, Privacy Act 2020 IPP 5 | 600k PBKDF2 floor, IPC channel isolation, mandatory secret redaction |

Rules as of 2026-11-29.

### How it stays current

A daily automated watch workflow (`.github/workflows/watch.yml`) runs every morning at 06:00 UTC:
- It checks all official regulatory sources defined in `sources.lock.json` (CCCS ITSP.40.111, CCCS ITSG-33, PIPEDA Principle 7, NIST SP 800-63B, CISA CPG, FTC Safeguards).
- It extracts normalized text, computes cryptographic SHA-256 hashes, and detects upstream changes against `watch/latest.json`.
- When changes occur, it writes an audit record to `watch/<country>/<YYYY-MM-DD>.json` and opens a GitHub issue for human engineering review.
- The workflow never modifies security rules automatically; human engineers verify regulatory implications before updating policy thresholds.
- At runtime, `checkSourceFreshness(country)` warns if vault policy rules are older than the latest upstream source revision.

## Depository Data-Access & Archive Manifest Verifier

The `depository-access` module provides `DepositoryAccessBroker` for secure ingestion, querying, and cryptographic validation of scientific archive records and deposition manifests (e.g. 3DEM volume maps, coordinate models, and accession metadata).

### Features
- **Accession Validation**: Validates accession number formats (`EMD-XXXX`, `PDB-XXXX`, `DEP-XXXXX`) against strict regex boundaries to prevent path traversal and arbitrary injection.
- **Cryptographic Manifest Verification**: Calculates SHA-256 digests over raw payload buffers to ensure downloaded archive items match registered deposition manifests.
- **Resolution Range Querying**: Filters scientific entries by resolution in Ångströms (`minResolution` / `maxResolution`) and deposition status (`HOLD`, `REL`, `OBS`).
- **Audit Logging**: Emits append-only chronological access logs for all `GET`, `REGISTER`, `VERIFY`, and `QUERY` operations.

### Example

```typescript
import { DepositoryAccessBroker } from "bitwarden-desktop-vault-ipc";

const broker = new DepositoryAccessBroker();

// 1. Register archive deposition record
broker.registerEntry({
  accessionId: "EMD-1234",
  title: "Cryo-EM reconstruction of macromolecular complex",
  depositionDate: "2026-11-29",
  resolutionAngstroms: 2.8,
  checksumSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  fileSizeBytes: 1048576,
  status: "REL",
});

// 2. Query entries by resolution range
const highResEntries = broker.queryEntries({ maxResolution: 3.0 });
console.log(`Found ${highResEntries.length} high-resolution entries.`);

// 3. Verify manifest integrity against downloaded file
const verifyResult = broker.verifyManifest("EMD-1234", rawBuffer);
if (verifyResult.valid) {
  console.log("Checksum verified against official deposition manifest.");
}
```

### Not covered yet

- Provincial public sector health information custody (Ontario PHIPA / Alberta HIA).
- Hardware token FIDO2/WebAuthn attestation boundaries across isolated hypervisor environments.

Not legal or tax advice - check the official source.

## Cross-Repo Vault IPC Compliance Gate (`govpass`)

The public `evaluateVaultPolicy`, `DesktopIpcBroker`, and `redactForLog` exports integrate with [`govpass`](https://github.com/itsoumya-d/govpass) via `integrations/bitwarden-desktop-vault-ipc/adapter.ts`, gating desktop vault IPC sessions on regional policy, frame/origin/replay checks, and log redaction.
Run end to end from `govpass`: `VAULT_IPC_REPO_PATH=../bitwarden-desktop-vault-ipc node integrations/bitwarden-desktop-vault-ipc/example.mjs` (`6 / 6` decisions matched, `2` approved / `4` blocked).
