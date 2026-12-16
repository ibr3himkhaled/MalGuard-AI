import type { AuthenticodeEvidence } from '@/lib/types'
import { Panel, StatusBadge } from '@/components/common'

const REASONS: Record<string, string> = {
  successful: 'Digest verified',
  invalid_digest: 'Invalid digest',
  certificate_error: 'Certificate verification error',
  countersigner_error: 'Countersignature verification error',
  inconsistent_digest_algorithm: 'Inconsistent digest algorithm',
  parse_error: 'Signature could not be parsed',
  not_applicable: 'Not applicable',
}

function integrityTone(integrity: string): 'success' | 'critical' | 'warning' | 'neutral' {
  if (integrity === 'valid') return 'success'
  if (integrity === 'invalid') return 'critical'
  if (integrity === 'unverifiable') return 'warning'
  return 'neutral'
}

function reasonLabel(reason?: string | null) {
  if (!reason) return 'Not available'
  return REASONS[reason] ?? reason
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-[11px]">
      <span className="mg-mono w-28 shrink-0 text-ink-3">{label}</span>
      <span className="text-ink-2">{children}</span>
    </div>
  )
}

/**
 * Authenticode evidence produced by the backend. Presence (certificates are
 * embedded) and integrity (the digest matches the file) are separate claims;
 * a valid signature is evidence, not a benign verdict.
 */
export function AuthenticodePanel({ record }: { record: AuthenticodeEvidence | null }) {
  if (!record) {
    return (
      <Panel eyebrow="Authenticode" title="Signature verification">
        <p className="text-xs text-ink-3">
          Not available. No verification result was recorded for this analysis.
        </p>
      </Panel>
    )
  }

  const certs = Number(record.num_certs ?? 0)
  const present = certs > 0
  const integrity = present ? (record.signature_integrity || 'unverifiable') : 'not_applicable'
  const integrityLabel = integrity.charAt(0).toUpperCase() + integrity.slice(1)
  const signedAt = Number(record.latest_signing_time ?? 0)

  return (
    <Panel eyebrow="Authenticode" title="Signature verification">
      <div className="space-y-1.5">
        <Row label="Signature">{present ? 'Present' : 'Absent'}</Row>
        <Row label="Integrity">
          <StatusBadge tone={integrityTone(integrity)}>{integrityLabel}</StatusBadge>
        </Row>
        <Row label="Signer">{record.signer_name || 'Not available'}</Row>
        {record.verified_publisher !== undefined ? (
          <Row label="Digest-verified signer">
            {record.verified_publisher || 'Not verified'}
          </Row>
        ) : null}
        <Row label="Program name">{record.program_name || 'Not available'}</Row>
        <Row label="Verification">{reasonLabel(record.signature_reason)}</Row>
        {record.chain_validation ? (
          <Row label="Chain">{record.chain_validation.replace(/_/g, ' ')}</Row>
        ) : null}
        {record.timestamp_present !== undefined ? (
          <Row label="Timestamp">
            {record.timestamp_present === null
              ? 'Not available'
              : record.timestamp_present
                ? 'Present (not validated)'
                : 'Absent'}
          </Row>
        ) : null}
        {record.certificate_validity ? (
          <Row label="Cert validity">
            {record.certificate_validity.replace(/_/g, ' ')}
          </Row>
        ) : null}
        {present ? (
          <Row label="Certificates">
            {certs} certificate{certs === 1 ? '' : 's'}
            {record.self_signed ? ' · self-signed' : ''}
          </Row>
        ) : null}
        {present && signedAt > 0 ? (
          <Row label="Signed at">{new Date(signedAt * 1000).toLocaleString()}</Row>
        ) : null}
      </div>
      <p className="mt-2 text-[11px] text-ink-3">
        {present
          ? record.signature_verified
            ? 'The Authenticode signature matches this file\'s digest. Certificate-chain trust and current certificate validity have not been evaluated. A signature is not a malware verdict, and an invalid signature is evidence rather than proof of malware.'
            : 'A valid signature means the signature matches the file. Certificate-chain trust and current certificate validity have not been evaluated. It is not a malware verdict, and an invalid signature is evidence rather than proof of malware.'
          : 'This file carries no embedded Authenticode signature.'}
      </p>
    </Panel>
  )
}
