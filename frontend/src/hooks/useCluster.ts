import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as clusterApi from '@/api/cluster'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

export function useClusterStatus() {
  return useQuery({ queryKey: ['cluster-status'], queryFn: clusterApi.getClusterStatus, refetchInterval: 5000 })
}

export function useClusterWorkers() {
  return useQuery({ queryKey: ['cluster-workers'], queryFn: clusterApi.listClusterWorkers, refetchInterval: 5000 })
}

export function useRestartWorker() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (nodeId: string) => clusterApi.restartWorker(nodeId),
    onSuccess: (_data, nodeId) => {
      notifySuccess(`Worker ${nodeId} restarted`)
      queryClient.invalidateQueries({ queryKey: ['cluster-workers'] })
      queryClient.invalidateQueries({ queryKey: ['cluster-status'] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not restart worker')),
  })
}
