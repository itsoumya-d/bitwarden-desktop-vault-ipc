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

Rules as of 2026-11-28.

### Not covered yet

- Provincial public sector health information custody (Ontario PHIPA / Alberta HIA).
- Hardware token FIDO2/WebAuthn attestation boundaries across isolated hypervisor environments.

Not legal or tax advice - check the official source.
