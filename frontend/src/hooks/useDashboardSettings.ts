import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as scanApi from '@/api/scan'
import type { DashboardSettings } from '@/types/api'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

export function useDashboardSettings() {
  return useQuery({ queryKey: ['dashboard-settings'], queryFn: scanApi.getDashboardSettings })
}

export function useUpdateDashboardSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Partial<DashboardSettings>) => scanApi.updateDashboardSettings(payload),
    onSuccess: () => {
      notifySuccess('Settings saved')
      queryClient.invalidateQueries({ queryKey: ['dashboard-settings'] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not save settings')),
  })
}
