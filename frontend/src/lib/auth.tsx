import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from './api'
import type { AuthUser } from './types'

interface AuthContextValue {
  user: AuthUser | null
  isAdmin: boolean
  loading: boolean
  refresh: () => Promise<void>
  signIn: (username: string, password: string) => Promise<void>
  signUp: (username: string, password: string) => Promise<void>
  signOut: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [isAdmin, setIsAdmin] = useState(false)
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  const refresh = useCallback(async () => {
    try {
      const me = await api.auth.me()
      setUser(me.authenticated ? me.user : null)
      setIsAdmin(Boolean(me.is_admin || me.user?.role === 'admin'))
    } catch {
      setUser(null)
      setIsAdmin(false)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
    const onUnauthorized = () => {
      setUser(null)
      setIsAdmin(false)
      const next = encodeURIComponent(window.location.pathname + window.location.search)
      navigate(`/login?next=${next}`, { replace: true })
    }
    window.addEventListener('malguard:unauthorized', onUnauthorized)
    return () => window.removeEventListener('malguard:unauthorized', onUnauthorized)
  }, [navigate, refresh])

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      isAdmin,
      loading,
      refresh,
      signIn: async (username, password) => {
        await api.auth.login(username, password)
        await refresh()
      },
      signUp: async (username, password) => {
        await api.auth.signup(username, password)
        await refresh()
      },
      signOut: async () => {
        try {
          await api.auth.logout()
        } finally {
          setUser(null)
          setIsAdmin(false)
          navigate('/login', { replace: true })
        }
      },
    }),
    [user, isAdmin, loading, navigate, refresh],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth requires AuthProvider')
  return context
}
