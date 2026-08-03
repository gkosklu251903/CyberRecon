import { useForm } from 'react-hook-form'
import { useLocation, useNavigate } from 'react-router-dom'
import type { Location } from 'react-router-dom'
import { useEffect } from 'react'
import { Button } from '@/components/ui/Button'
import { useLogin } from '@/hooks/useAuth'
import { useAuthStore } from '@/store/authStore'

interface LoginForm {
  username: string
  password: string
}

export function LoginPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const isAuthenticated = useAuthStore((state) => state.isAuthenticated)
  const loginMutation = useLogin()
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginForm>({ defaultValues: { username: '', password: '' } })

  useEffect(() => {
    if (isAuthenticated) {
      const redirectTo = (location.state as { from?: Pick<Location, 'pathname'> } | null)?.from?.pathname ?? '/'
      navigate(redirectTo, { replace: true })
    }
  }, [isAuthenticated, location.state, navigate])

  const onSubmit = (values: LoginForm) => {
    loginMutation.mutate(values)
  }

  return (
    <div>
      <h1 className="text-lg font-semibold text-slate-900 dark:text-white mb-1">Sign in</h1>
      <p className="text-sm text-slate-500 dark:text-slate-400 mb-5">Manage scans, workflows, and reports.</p>

      <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
        <div>
          <label htmlFor="username" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
            Username
          </label>
          <input
            id="username"
            {...register('username', { required: true })}
            className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            autoFocus
          />
          {errors.username && <p className="text-xs text-critical mt-1">Username is required.</p>}
        </div>
        <div>
          <label htmlFor="password" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
            Password
          </label>
          <input
            id="password"
            type="password"
            {...register('password', { required: true })}
            className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
          />
          {errors.password && <p className="text-xs text-critical mt-1">Password is required.</p>}
        </div>
        <Button type="submit" className="w-full" isLoading={loginMutation.isPending}>
          Sign in
        </Button>
      </form>

      <p className="mt-5 text-xs text-slate-500 dark:text-slate-400 text-center">
        Seed users: <code className="font-mono">admin</code> / <code className="font-mono">analyst</code> /{' '}
        <code className="font-mono">viewer</code> — password <code className="font-mono">changeme</code>
      </p>
    </div>
  )
}
