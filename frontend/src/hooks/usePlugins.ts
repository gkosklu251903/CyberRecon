import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as pluginsApi from '@/api/plugins'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

export function usePlugins() {
  return useQuery({ queryKey: ['plugins'], queryFn: pluginsApi.listPlugins })
}

export function usePlugin(name: string | undefined) {
  return useQuery({
    queryKey: ['plugin', name],
    queryFn: () => pluginsApi.getPlugin(name as string),
    enabled: Boolean(name),
  })
}

export function useTogglePlugin() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ name, enabled }: { name: string; enabled: boolean }) =>
      enabled ? pluginsApi.enablePlugin(name) : pluginsApi.disablePlugin(name),
    onSuccess: (_data, variables) => {
      notifySuccess(`${variables.name} ${variables.enabled ? 'enabled' : 'disabled'}`)
      queryClient.invalidateQueries({ queryKey: ['plugins'] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not update plugin')),
  })
}
