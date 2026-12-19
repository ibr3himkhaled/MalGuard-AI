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
import { AlertCircle, ArrowRight, Eye, EyeOff, KeyRound, Loader2, UserRound } from 'lucide-react'
import type { Bootstrap } from '@/lib/types'

const loginSchema = z.object({
  username: z.string().min(1, 'Enter your username.').max(64, 'Username is too long.'),
  password: z.string().min(1, 'Enter your password.'),
})

type LoginInput = z.infer<typeof loginSchema>

export default function Login(): ReactElement {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { signIn } = useAuth()
  const [bootstrap, setBootstrap] = useState<Bootstrap | null>(null)
  const [bootstrapError, setBootstrapError] = useState<string | null>(null)
  const [serverError, setServerError] = useState<string | null>(null)
  const [showPassword, setShowPassword] = useState(false)
  const buildVersion = bootstrap?.runtime.app_version

  // Only same-origin relative paths are navigable; reject scheme-relative
  // URLs such as '//evil.com', which also start with '/'.
  const next = searchParams.get('next')
  const safeNext =
    next !== null &&
    next.startsWith('/') &&
    !next.startsWith('//') &&
    next !== '/login' &&
    next !== '/signup'
      ? next
      : '/dashboard'

  const form = useForm<LoginInput>({
    resolver: zodResolver(loginSchema),
    defaultValues: { username: '', password: '' },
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
      await signIn(data.username, data.password)
      navigate(safeNext, { replace: true })
    } catch (error) {
      setServerError(error instanceof ApiError ? error.detail : 'Sign in failed. Try again.')
    }
  })

  if (bootstrapError) {
    return (
      <SignInShell step="01 / Sign in" title="Sign in to MalGuard"
      build={buildVersion}>
        <ErrorState message={bootstrapError} onRetry={loadBootstrap} />
      </SignInShell>
    )
  }

  if (!bootstrap) {
    return (
      <SignInShell step="01 / Sign in" title="Sign in to MalGuard"
      build={buildVersion}>
        <LoadingBlock rows={3} label="Loading sign-in form" />
      </SignInShell>
    )
  }

  return (
    <SignInShell
      step="01 / Sign in"
      title="Sign in to MalGuard"
      build={buildVersion}
      lede="File analysis is restricted to authenticated users."
      footer={
        bootstrap.signup.open ? (
          <>No account yet? <Link to="/signup" className="mg-auth-link">Create one</Link> during first-run setup.</>
        ) : (
          <>Need an account? <Link to="/signup" className="mg-auth-link">View sign-up status</Link> — {bootstrap.signup.title}.</>
        )
      }
    >
      <form onSubmit={onSubmit} className="mg-auth-form">
        {serverError && <ErrorState message={serverError} />}

        <div className="mg-field">
          <Label htmlFor="login-username" className="mg-field-label">Username</Label>
          <div className="mg-field-shell">
            <UserRound className="mg-field-icon" aria-hidden="true" />
            <Input
              id="login-username"
              className="mg-auth-input"
              aria-describedby={errors.username ? 'login-username-error' : undefined}
              aria-invalid={!!errors.username}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={64}
              {...register('username')}
            />
          </div>
          {errors.username && (
            <p id="login-username-error" role="alert" className="mg-field-error">
              <AlertCircle aria-hidden="true" />
              {errors.username.message}
            </p>
          )}
        </div>

        <div className="mg-field">
          <Label htmlFor="login-password" className="mg-field-label">Password</Label>
          <div className="mg-field-shell">
            <KeyRound className="mg-field-icon" aria-hidden="true" />
            <Input
              id="login-password"
              className="mg-auth-input mg-auth-input-password"
              type={showPassword ? 'text' : 'password'}
              aria-describedby={errors.password ? 'login-password-error' : undefined}
              aria-invalid={!!errors.password}
              autoComplete="current-password"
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
          {errors.password && (
            <p id="login-password-error" role="alert" className="mg-field-error">
              <AlertCircle aria-hidden="true" />
              {errors.password.message}
            </p>
          )}
        </div>

        <Button type="submit" disabled={isSubmitting} aria-busy={isSubmitting} className="mg-auth-submit">
          <span>{isSubmitting ? 'Signing in…' : 'Sign in'}</span>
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
