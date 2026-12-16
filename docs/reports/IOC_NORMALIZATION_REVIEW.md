# IOC Normalization Review

Date: 2026-12-16
Reference analysis: `e3728b89-f042-4364-aae7-ad2382b6bffd` (signed PE, 8,724,776 bytes)

## 1. What the reference extraction produced

Eight URL indicators, all `informational`, all unvalidated:

| Offset | Original value (abridged) |
|--------|---------------------------|
| 773350 | Microsoft URL (settings/schema family) |
| 2544244 | Sectigo CRL URL |
| 2544332 | `…RootR46.p7c0#` |
| 2545931 | Sectigo CRL URL |
| 2548670 | Sectigo CRL URL |
| 2550415 | `…RootR46.crl0` |
| 2550504 | `…CertificationAuthority.crl05` |
| 2552152 | Sectigo CRL URL |

Metadata: `ioc_observations` empty, no external validation, weak/contextual
confidence, `informational` severity, zero risk points. The URLs live in the
embedded certificate data of the signer chain — they are certificate
distribution infrastructure, not command-and-control.

## 2. Defects found

1. **Schema identifiers were extracted as network IOCs.** The filter excluded
   `http://schemas.microsoft.com/smi/2005/WindowSettings` but not
   `http://schemas.microsoft.com/SMI/2016/WindowsSettings`. A namespace
   identifier is not a network endpoint.
2. **Certificate infrastructure looked like ordinary network indicators.**
   CRL/CPS/AIA endpoints were extracted and tagged `network`, with nothing
   distinguishing them from a real C2 URL.
3. **Provenance used the normalized value.** `raw_evidence_reference` was built
   from the normalized URL. Normalization rebuilds the URL via `urlunparse`,
   which drops a trailing empty fragment, so `…RootR46.p7c0#` was recorded
   without its `#`. The evidence no longer matched the observed bytes.
4. **The `.crl0`, `.p7c0#` tails were the true extraction boundary.** The DER
   bytes immediately after the URL were included by the URL matcher. The
   reviewed issue was *not* normalization trimming: the normalizer preserves the
   path and fragment as parsed. The fix keeps the exact observed value in
   evidence so the boundary is auditable.
5. **Duplicate handling was inconsistent.** The extractor deduplicated by
   `(type, normalized_value, origin)`; the pipeline evidence writer had no
   dedup at all, so calling it directly could emit the same indicator twice.

## 3. What changed

`malguard/security_intelligence/ioc/extractor.py`

- `_is_schema_identifier_url` now treats
  `/smi/<year>/windows?settings` on `microsoft.com` (and subdomains) as a schema
  identifier, like the existing XAML/winfx/xmlns paths.
- `_url_tags` now requires provenance for a confirmed certificate-infrastructure
  tag. A URL whose own bytes lie inside the PE SECURITY (certificate) directory
  and that has a certificate-shaped host/path is tagged
  `["certificate_infrastructure", "informational"]`. Without provenance, a
  certificate host prefix plus a certificate path hint is only
  `["network", "potential_certificate_infrastructure", "informational"]`
  (explicitly unverified). A suffix or host prefix alone stays `network`, so an
  arbitrary `.crl`/`.cer`/`.der` URL and an attacker-controlled `crl.`/`ocsp.`
  host are not silently trusted. Reference and documentation paths keep
  `reference`; everything else stays `network`.
- `_pe_certificate_range` reads the data-directory SECURITY entry from a bounded
  PE32/PE32+ header; `extract_from_bytes` uses it to mark URL matches inside the
  certificate table. No provenance is invented for other analyzers or decoded
  text.

`malguard/security_intelligence/pipeline.py` — `_add_ioc_evidence`

- `indicator_value` remains `ioc.original_value`.
- `raw_evidence_reference` is now
  `ioc:<origin>:<type>:<original_value>`, so a dropped fragment delimiter can
  never rewrite provenance.
- Tags always include `ioc`; `informational` is added, because extraction alone
  is not confirmation.
- Duplicate key is `(indicator_type, normalized_value, content_origin)`,
  matching the extractor's `deduplicate_iocs`. Genuinely equivalent indicators
  collapse to one row; the first observation keeps its offset and original
  value. Different normalized values and different origins stay separate.
- No trailing-character trimming was added. A `.crl0` boundary is preserved and
  reviewed, not silently corrected; blind trimming would corrupt any genuinely
  numeric URL tail.

## 4. What stays separate

- Informational IOCs are not confirmed threat intelligence and carry zero risk
  points (`test_informational_observation_is_kept_at_zero_points`).
- `MISP not_configured` does not turn IOCs into validated indicators; external
  enrichment stays unavailable and is reported as such.
- Certificate infrastructure is context about the signing chain, not evidence
  of network behaviour by the sample.

## 5. Verification

`tests/unit/test_security_intelligence/test_ioc_provenance.py`

- Microsoft `SMI/2016/WindowsSettings` is not extracted as a URL indicator.
- A Sectigo CRL URL is tagged `certificate_infrastructure` and `informational`
  only with certificate-table provenance; in ordinary strings it is a visible
  `potential_certificate_infrastructure` network indicator, and an arbitrary
  `.crl` URL on an unrelated host is only `network`.
- Evidence keeps the original `…p7c0#` value and reference, plus `informational`
  and `ioc` tags.
- Equivalent indicators deduplicate to one row; a distinct URL is preserved.

`tests/unit/test_security_intelligence/test_ioc_url_candidates.py` and
`test_ioc_namespace_classification.py` continue to pass unchanged.

## 6. Residual limitations

- The raw installer bytes are not available in this workspace, so the exact
  byte at each offset could not be re-inspected. Offsets and values above come
  from the stored record.
- Boundary detection for URLs remains regex-based; a non-URL byte adjacent to a
  path can still be captured. Keeping the original value makes this visible
  instead of hiding it behind normalization.
