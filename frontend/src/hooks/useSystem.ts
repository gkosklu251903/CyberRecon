import { useQuery } from '@tanstack/react-query'
import * as systemApi from '@/api/system'
import { useAuthStore } from '@/store/authStore'

export function useSystemInfo() {
  return useQuery({ queryKey: ['system-info'], queryFn: systemApi.getSystemInfo })
}

export function useSystemConfig() {
  const role = useAuthStore((state) => state.role)
  return useQuery({
    queryKey: ['system-config'],
    queryFn: systemApi.getSystemConfig,
    enabled: role === 'ADMIN',
  })
}
