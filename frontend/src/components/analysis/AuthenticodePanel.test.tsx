import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { AuthenticodePanel } from './AuthenticodePanel'

describe('AuthenticodePanel', () => {
  it('shows the certificate signer and the program name separately', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 4,
          self_signed: 0,
          signature_integrity: 'valid',
          signature_reason: 'successful',
          signer_name: 'JAM Software GmbH',
          program_name: 'TreeSize Free',
        }}
      />,
    )
    expect(screen.getByText('Present')).toBeInTheDocument()
    expect(screen.getByText('Valid')).toBeInTheDocument()
    expect(screen.getByText('Digest verified')).toBeInTheDocument()
    const signerRow = screen.getByText('Signer').closest('div')
    expect(signerRow).toHaveTextContent('JAM Software GmbH')
    expect(signerRow).not.toHaveTextContent('TreeSize Free')
    const programRow = screen.getByText('Program name').closest('div')
    expect(programRow).toHaveTextContent('TreeSize Free')
  })

  it('describes a digest-verified signer without claiming chain trust', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 4,
          signature_integrity: 'valid',
          signature_reason: 'successful',
          signature_verified: true,
          verified_publisher: 'JAM Software GmbH',
          signer_name: 'JAM Software GmbH',
          chain_validation: 'not_evaluated',
          timestamp_present: true,
          timestamp_verification: 'not_evaluated',
          certificate_validity: 'not_evaluated',
        }}
      />,
    )
    expect(screen.getByText('Digest-verified signer')).toBeInTheDocument()
    expect(screen.queryByText('Verified publisher')).not.toBeInTheDocument()
    expect(
      screen.getByText(/Certificate-chain trust and current certificate validity have not been evaluated/),
    ).toBeInTheDocument()
    expect(screen.getAllByText('not evaluated').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('Present (not validated)')).toBeInTheDocument()
  })

  it('does not borrow a missing program name from the signer', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 4,
          signature_integrity: 'valid',
          signature_reason: 'successful',
          signer_name: 'JAM Software GmbH',
        }}
      />,
    )
    expect(screen.getByText('Signer').closest('div')).toHaveTextContent('JAM Software GmbH')
    expect(screen.getByText('Program name').closest('div')).toHaveTextContent('Not available')
  })

  it('does not promote a legacy program name to the signer', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 4,
          signature_integrity: 'valid',
          signature_reason: 'successful',
          program_name: 'TreeSize Free',
        }}
      />,
    )
    expect(screen.getByText('Signer').closest('div')).toHaveTextContent('Not available')
    expect(screen.getByText('Program name').closest('div')).toHaveTextContent('TreeSize Free')
  })

  it('shows an invalid digest as a separate claim from presence', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 4,
          signature_integrity: 'invalid',
          signature_reason: 'invalid_digest',
          signer_name: 'JAM Software GmbH',
          program_name: 'TreeSize Free',
        }}
      />,
    )
    expect(screen.getByText('Present')).toBeInTheDocument()
    expect(screen.getByText('Invalid')).toBeInTheDocument()
    expect(screen.getByText('Invalid digest')).toBeInTheDocument()
    expect(screen.getByText('JAM Software GmbH')).toBeInTheDocument()
    expect(screen.getByText('TreeSize Free')).toBeInTheDocument()
  })

  it('does not collapse unverifiable into invalid', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 2,
          signature_integrity: 'unverifiable',
          signature_reason: 'AuthenticodeParseError',
        }}
      />,
    )
    expect(screen.getByText('Unverifiable')).toBeInTheDocument()
    expect(screen.getByText('AuthenticodeParseError')).toBeInTheDocument()
    expect(screen.queryByText('Invalid')).not.toBeInTheDocument()
  })

  it('reports an unsigned file as absent and not applicable', () => {
    render(
      <AuthenticodePanel
        record={{
          num_certs: 0,
          signature_integrity: 'not_applicable',
          signature_reason: 'not_applicable',
        }}
      />,
    )
    expect(screen.getByText('Absent')).toBeInTheDocument()
    expect(screen.getAllByText('Not applicable').length).toBeGreaterThan(0)
    expect(screen.queryByText('Present')).not.toBeInTheDocument()
  })

  it('reports a record without verification metadata as not available', () => {
    render(<AuthenticodePanel record={null} />)
    expect(screen.getByText(/Not available/)).toBeInTheDocument()
  })
})
