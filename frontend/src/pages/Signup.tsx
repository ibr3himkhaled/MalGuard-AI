import { useCallback, useEffect, useState, type ReactElement } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ErrorState, LoadingBlock } from '@/components/common'
import { SignInShell } from '@/components/shell/SignInShell'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { api, ApiError } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { AlertCircle, ArrowRight, Eye, EyeOff, KeyRound, Loader2, ShieldCheck, UserRound } from 'lucide-react'
import type { Bootstrap } from '@/lib/types'

const signupSchema = z.object({
  username: z.string().min(1, 'Enter a username.').max(64, 'Username is too long.'),
  password: z
    .string()
    .min(1, 'Enter a password.')
    .max(1024, 'Password is too long.')
    .refine(
      (value) => value.length === 0 || (value.length >= 12 && /\D/.test(value)),
      'At least 12 characters, and not only digits.',
    ),
  confirm: z.string().min(1, 'Confirm your password.'),
}).refine((data) => data.password === data.confirm, {
  path: ['confirm'],
  message: 'Passwords do not match.',
})

type SignupInput = z.infer<typeof signupSchema>

export default function Signup(): ReactElement {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { signUp } = useAuth()
  const [bootstrap, setBootstrap] = useState<Bootstrap | null>(null)
  const [bootstrapError, setBootstrapError] = useState<string | null>(null)
  const [serverError, setServerError] = useState<string | null>(null)
  const [showPassword, setShowPassword] = useState(false)
  const buildVersion = bootstrap?.runtime.app_version

  // Only same-origin relative paths are navigable; reject scheme-relative
  // URLs such as '//evil.com', which also start with '/'.
  const next = searchParams.get('next')
  const safeNext =
    next !== null && next.startsWith('/') && !next.startsWith('//') ? next : '/dashboard'

  const form = useForm<SignupInput>({
    resolver: zodResolver(signupSchema),
    defaultValues: { username: '', password: '', confirm: '' },
  })
  const { register, handleSubmit, formState: { errors, isSubmitting } } = form

  const loadBootstrap = useCallback(() => {
    setBootstrap(null)
    setBootstrapError(null)
    return api.bootstrap().then(
      (data) => setBootstrap(data),
      (error) => {
        setBootstrapError(error instanceof ApiError ? error.detail : 'Unable to load setup status.')
      },
    )
  }, [])

  useEffect(() => {
    void loadBootstrap()
  }, [loadBootstrap])

  const onSubmit = handleSubmit(async (data) => {
    setServerError(null)
    try {
      await signUp(data.username, data.password)
      navigate(safeNext, { replace: true })
    } catch (error) {
      setServerError(error instanceof ApiError ? error.detail : 'Account creation failed. Try again.')
    }
  })

  if (bootstrapError) {
    return (
      <SignInShell step="02 / Setup" title="Create account"
      build={buildVersion} badge="SETUP / 02">
        <ErrorState message={bootstrapError} onRetry={loadBootstrap} />
      </SignInShell>
    )
  }

  if (!bootstrap) {
    return (
      <SignInShell step="02 / Setup" title="Create account"
      build={buildVersion} badge="SETUP / 02">
        <LoadingBlock rows={3} label="Loading sign-up form" />
      </SignInShell>
    )
  }

  // First-run setup is closed once an administrator account exists.
  if (!bootstrap.signup.open) {
    return (
      <SignInShell
        step="02 / Setup"
        title={bootstrap.signup.title}
        build={buildVersion}
        lede={bootstrap.signup.explanation}
        badge="SETUP / 02"
      >
        <Link to="/login" className="mg-auth-submit mg-auth-submit-link">
          <span>Sign in</span>
          <span className="mg-auth-submit-arrow">
            <ArrowRight aria-hidden="true" />
          </span>
        </Link>
      </SignInShell>
    )
  }

  return (
    <SignInShell
      step="02 / Setup"
      title="Create account"
      build={buildVersion}
      lede="First-run setup. This creates the administrator account and closes permanently once one exists."
      badge="SETUP / 02"
      footer={<>Already have an account? <Link to="/login" className="mg-auth-link">Sign in</Link></>}
    >
      <form onSubmit={onSubmit} className="mg-auth-form">
        {serverError && <ErrorState message={serverError} />}

        <div className="mg-field">
          <Label htmlFor="signup-username" className="mg-field-label">Username</Label>
          <div className="mg-field-shell">
            <UserRound className="mg-field-icon" aria-hidden="true" />
            <Input
              id="signup-username"
              className="mg-auth-input"
              aria-describedby={errors.username ? 'signup-username-error' : undefined}
              aria-invalid={!!errors.username}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={64}
              {...register('username')}
            />
          </div>
          {errors.username && (
            <p id="signup-username-error" role="alert" className="mg-field-error">
              <AlertCircle aria-hidden="true" />
              {errors.username.message}
            </p>
          )}
        </div>

        <div className="mg-field">
          <Label htmlFor="signup-password" className="mg-field-label">Password</Label>
          <div className="mg-field-shell">
            <KeyRound className="mg-field-icon" aria-hidden="true" />
            <Input
              id="signup-password"
              className="mg-auth-input mg-auth-input-password"
              type={showPassword ? 'text' : 'password'}
              aria-describedby={errors.password ? 'signup-password-error' : 'signup-password-hint'}
              aria-invalid={!!errors.password}
              autoComplete="new-password"
              maxLength={1024}
              {...register('password')}
            />
            <button
              type="button"
              className="mg-password-toggle"
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              aria-pressed={showPassword}
              disabled={isSubmitting}
              onClick={() => setShowPassword((show) => !show)}
            >
              {showPassword ? (
                <EyeOff aria-hidden="true" />
              ) : (
                <Eye aria-hidden="true" />
              )}
            </button>
          </div>
          {!errors.password && (
            <p id="signup-password-hint" className="mg-field-hint">
              At least 12 characters, and not only digits.
            </p>
          )}
          {errors.password && (
            <p id="signup-password-error" role="alert" className="mg-field-error">
              <AlertCircle aria-hidden="true" />
              {errors.password.message}
            </p>
          )}        </div>

        <div className="mg-field">
          <Label htmlFor="signup-confirm" className="mg-field-label">Confirm password</Label>
          <div className="mg-field-shell">
            <ShieldCheck className="mg-field-icon" aria-hidden="true" />
            <Input
              id="signup-confirm"
              className="mg-auth-input"
              type="password"
              aria-describedby={errors.confirm ? 'signup-confirm-error' : undefined}
              aria-invalid={!!errors.confirm}
              autoComplete="new-password"
              maxLength={1024}
              {...register('confirm')}
            />
          </div>
          {errors.confirm && (
            <p id="signup-confirm-error" role="alert" className="mg-field-error">
              <AlertCircle aria-hidden="true" />
              {errors.confirm.message}
            </p>
          )}
        </div>

        <Button type="submit" disabled={isSubmitting} aria-busy={isSubmitting} className="mg-auth-submit">
          <span>{isSubmitting ? 'Creating account…' : 'Create account'}</span>
          {isSubmitting ? (
            <Loader2 className="mg-spin" aria-hidden="true" />
          ) : (
            <span className="mg-auth-submit-arrow">
              <ArrowRight aria-hidden="true" />
            </span>
          )}
        </Button>
      </form>
    </SignInShell>
  )
}
