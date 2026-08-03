import { useMutation } from '@tanstack/react-query'
import { login as loginRequest } from '@/api/auth'
import { useAuthStore } from '@/store/authStore'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

export function useLogin() {
  const login = useAuthStore((state) => state.login)

  return useMutation({
    mutationFn: ({ username, password }: { username: string; password: string }) => loginRequest(username, password),
    onSuccess: (data, variables) => {
      login(data.access_token, variables.username, data.role)
      notifySuccess(`Signed in as ${variables.username}`)
    },
    onError: (error) => {
      notifyError(apiErrorMessage(error, 'Login failed'))
    },
  })
}
