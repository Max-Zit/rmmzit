# Analysis: Issue #48 — Defender "Trojan:Script/Wacatac.B!ml" False Positive

**Conclusion:** Not a code bug. A known Windows Defender ML false positive against unsigned RMM binaries. Mitigation is Authenticode signing (already planned by vendor).

## Technical Analysis

`Wacatac.B!ml` is a documented false positive class targeting unsigned remote management binaries that use:
- Screen capture APIs (BitBlt — `internal/rd/capture_windows.go:161`)
- Process token manipulation (OpenProcessToken/DuplicateTokenEx — `internal/agent/spawn_windows.go:56`)

These are standard RMM patterns but look suspicious to ML heuristics without publisher reputation.

Source code review confirms clean behavior:
- Updates downloaded via TLS-pinned connections with Ed25519 manifest verification (`internal/agent/update.go:134-172`)
- SHA-256 constant-time hash verification before execution
- MSI installer run via msiexec with logging (`internal/agent/update_windows.go:20`)
- Version metadata embedded via go-winres (`packaging/windows/build-msi.ps1:51-53`)

## Mitigation: Authenticode Signing

The build system already supports signing (`packaging/windows/build-msi.ps1` accepts `-SignThumbprint` or `RMMZIT_SIGN_THUMBPRINT` env var). Once signed:
- ML models weight publisher reputation heavily → false positive resolves
- Defender for Endpoint (MDE) can allow by **publisher certificate** instead of per-file hash

## MDE Best Practice (Permanent Fix)

For Intune-managed devices (the exact deployment affected):
1. Ship signed agent with stable publisher name
2. Extract signing certificate's SHA-256 thumbprint
3. Create MDE policy allowing by certificate (not file hash)
4. Deploy via Intune/MEM

This ends per-version allow churn — new versions signed with the same cert are automatically allowed.

## Verification

Static analysis only. No runtime validation. Verified by source review that update mechanism is secure and standard.