# Authenticode signer label review

Scope: PR #114, branch `fix/script-ml-refusal-state`. This change is presentation
wording only. No backend field, score, risk level or verification logic changed.

## 1. The defect

`verified_publisher` was displayed as **Verified publisher**. That phrase claims
more than the measurement supports. The backend sets `verified_publisher` only
when `signature_integrity == "valid"`, which means the Authenticode signature
matches the file digest. It does **not** mean:

- the certificate chain is trusted or builds to a trusted root,
- the root is present in the local trust store,
- the certificate is currently valid (dates, revocation),
- the timestamp was cryptographically validated, or
- the vendor is trustworthy.

`chain_validation`, `timestamp_verification` and `certificate_validity` all
remain `not_evaluated`. A "Verified publisher" label read as "trusted/chain
validated", which the system never evaluated.

## 2. Wording now used

| Surface | Before | After |
|---------|--------|-------|
| React signer row | `Verified publisher` | `Digest-verified signer` |
| PDF signer row | `Verified publisher: X` | `Digest-verified signer: X` |
| React/PDF explanation | "matches the file" only | "signature matches this file's digest. Certificate-chain trust and current certificate validity have not been evaluated." |

The explanation is shown only when `signature_verified is true`, next to the
existing explicit lines:

- `Chain validation: not_evaluated`
- `Timestamp: Present (not validated)` / `Absent` / `Not available`
- `Certificate validity: not_evaluated`

An invalid digest still shows `Digest-verified signer: Not verified` (never a
publisher name), and an absent signature still makes no claim.

## 3. Backend contract unchanged

- `signature_verified`, `verified_publisher`, `chain_validation`,
  `timestamp_present`, `timestamp_verification`, `certificate_validity` keep
  their exact values and meanings.
- `frontend/src/lib/types.ts` is unchanged; no field was renamed.
- No score, feature or risk policy was touched. `verified_publisher` remains
  context/display only.

## 4. Tests

`tests/unit/test_report/test_authenticode_report.py`

- valid digest → report story contains `Digest-verified signer: JAM Software
  GmbH`, the digest-only explanation, `Chain validation: not_evaluated`,
  `Timestamp: Present (not validated)` and `Certificate validity:
  not_evaluated`; `Verified publisher` is absent.
- invalid digest → `Digest-verified signer: Not verified`, no signer name.

`frontend/src/components/analysis/AuthenticodePanel.test.tsx`

- renders `Digest-verified signer`, never `Verified publisher`;
- shows the chain/validity-not-evaluated explanation;
- keeps `not evaluated` for chain and validity and `Present (not validated)` for
  the timestamp.

`tests/unit/test_ml/test_authenticode_context.py` continues to assert that an
invalid digest never exposes `verified_publisher`, that `chain_validation` stays
`not_evaluated`, and that timestamp presence is not validation.

Historical records remain readable: the panel and PDF only render the new label
when the field is present, so an older record without context fields is shown as
before, with no new claim.

## 5. Limitations

- The system still does not perform chain validation, revocation checking or
  timestamp validation. The wording now says so instead of implying otherwise.
- No OS-level `WinVerifyTrust` equivalent was added; that would be a separate
  capability, not a wording fix.
