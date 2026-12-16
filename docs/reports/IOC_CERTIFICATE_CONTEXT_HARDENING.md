# IOC certificate-context hardening

Scope: PR #114, branch `fix/script-ml-refusal-state`. This change affects IOC
classification only. It adds no trusted-host allowlist, suppresses no IOC, and
changes no score.

## 1. The defect

`_url_tags` classified certificate infrastructure from shape alone:

```python
if host.startswith(("crl.", "crt.", "ocsp.")) or path.endswith(...) or "/cps":
    return ["certificate_infrastructure", "informational"]
```

Two problems followed:

1. **No provenance.** A URL containing `.crl` anywhere, or an attacker host named
   `crl.evil.example`, was presented as confirmed certificate infrastructure.
   Resemblance was being treated as evidence.
2. **Lost original values.** The reference extraction published
   `…RootR46.crl0` (trailing DER byte) and dropped a trailing `#` in the evidence
   reference because the normalized value replaced the original.

The reference file's eight stored URL IOCs are:

| Offset | Original value |
|--------|----------------|
| 773350 | `http://schemas.microsoft.com/SMI/2016/WindowsSettings` |
| 2544244 | `http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl0` |
| 2544332 | `http://crt.sectigo.com/SectigoPublicCodeSigningRootR46.p7c0#` |
| 2545931 | `https://sectigo.com/CPS0` |
| 2548670 | `https://sectigo.com/CPS0J` |
| 2550415 | `http://crl.sectigo.com/SectigoPublicTimeStampingRootR46.crl0` |
| 2550504 | `http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.p7c0#` |
| 2552152 | `http://crl.usertrust.com/USERTrustRSACertificationAuthority.crl05` |

They are all informational extraction evidence, not validated threat intel.

## 2. Provenance now required

`malguard/security_intelligence/ioc/extractor.py`

- **`_pe_certificate_range(data)`** reads the PE header under bounds: `MZ`, the
  e_lfanew at `0x3C`, the `PE\0\0` signature, the PE32/PE32+ optional-header
  magic, then data-directory index 4 (SECURITY / certificate table). It returns
  the byte span only when the entry is non-zero and lies inside the supplied
  bytes. This is real source provenance derived from the file, not a guess.
- **`extract_from_bytes`** passes that range to `extract_from_text`.
- **`extract_from_text(..., source_region=..., certificate_range=...)`** marks a
  URL `certificate_infrastructure` only when the match offset falls inside the
  certificate table **and** the URL is certificate-shaped (cert host prefix or
  cert path marker). `source_region` lets a caller declare a known origin.

Classification now has three distinct outcomes:

| Outcome | Tags | Meaning |
|---------|------|---------|
| Confirmed certificate infrastructure | `certificate_infrastructure`, `informational` | bytes came from the PE certificate table and the URL is certificate-shaped |
| Potential certificate infrastructure | `network`, `potential_certificate_infrastructure`, `informational` | certificate host prefix **and** path hint, but no provenance; explicitly unverified, still visible |
| Ordinary network | `network` | everything else, including arbitrary `.crl`/`.cer`/`.der` paths and attacker `crl.`/`ocsp.` hosts |

`_is_schema_identifier_url` continues to keep the Microsoft SMI settings schema
out of the network IOC list.

Original values, offsets and the `ioc:<origin>:<type>:<original_value>` evidence
reference are preserved; nothing is trimmed. The reference `.crl0` / `.p7c0#`
forms remain visible exactly as extracted.

## 3. Tests

`tests/unit/test_security_intelligence/test_ioc_provenance.py` — 13 cases, all
passing:

1. Microsoft SMI settings schema is not a network indicator.
2. Sectigo CRL endpoint is confirmed with certificate-table provenance.
3. USERTrust CRL endpoint is confirmed with certificate-table provenance.
4. Attacker `crl.`/`ocsp.` hosts are not confirmed and remain network.
5. Arbitrary `.crl` path on an unrelated host stays network.
6. Arbitrary `.cer` and `.der` paths stay network.
7. Generic URL stays `["network"]`.
8. Sectigo URL in ordinary strings is only `potential_certificate_infrastructure`.
9. The same URL with verified provenance is confirmed.
10. A synthetic PE with a SECURITY directory marks the in-range URL confirmed and
    the out-of-range attacker URL as plain network.
11. Evidence reference keeps the original value, including trailing `#`.
12. Equivalent indicators (same type/value across duplicate offsets) deduplicate.
13. Same normalized value from a different content origin stays separate.

The existing security-intelligence and deobfuscation suites also pass (193
tests), so the signature extension is backward compatible.

## 4. Limitations

- Confirmation is limited to PE certificate-table provenance. Other container
  formats (MSI, OOXML) have no equivalent embedded-certificate range here, so
  their certificate-shaped URLs remain potential/network.
- A certificate-table byte range proves where the bytes came from, not that the
  certificate is trusted or the host is safe. The tag stays `informational`.
- No global allowlist was added: a Sectigo host outside the certificate table is
  not trusted, and an in-table copy is still displayed with the exact original
  bytes.
