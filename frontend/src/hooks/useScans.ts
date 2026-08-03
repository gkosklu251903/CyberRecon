import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as scanApi from '@/api/scan'
import type { CreateScanPayload } from '@/api/scan'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

const ACTIVE_STATUSES = new Set(['queued', 'running'])

export function useScans(query?: string) {
  return useQuery({
    queryKey: ['scans', query ?? ''],
    queryFn: () => scanApi.listScans(query),
    refetchInterval: (q) => (q.state.data?.some((scan) => ACTIVE_STATUSES.has(scan.status)) ? 3000 : false),
  })
}

export function useScan(scanId: string | undefined) {
  return useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => scanApi.getScan(scanId as string),
    enabled: Boolean(scanId),
    refetchInterval: (q) => (q.state.data && ACTIVE_STATUSES.has(q.state.data.status) ? 2000 : false),
  })
}

export function useCreateScan() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateScanPayload) => scanApi.createScan(payload),
    onSuccess: () => {
      notifySuccess('Scan Started')
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      queryClient.invalidateQueries({ queryKey: ['stats'] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not start scan')),
  })
}

export function useDeleteScan() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (scanId: string) => scanApi.deleteScan(scanId),
    onSuccess: () => {
      notifySuccess('Scan removed')
      queryClient.invalidateQueries({ queryKey: ['scans'] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not remove scan')),
  })
}

export function useStats() {
  return useQuery({
    queryKey: ['stats'],
    queryFn: scanApi.getStats,
    refetchInterval: 5000,
  })
}
