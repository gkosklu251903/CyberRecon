import { apiClient } from '@/api/client'
import type { ClusterStatus, ClusterWorker, StandardResponse } from '@/types/api'

export async function getClusterStatus(): Promise<ClusterStatus> {
  const { data } = await apiClient.get<StandardResponse<ClusterStatus>>('/cluster/status')
  return data.data
}

export async function listClusterWorkers(): Promise<ClusterWorker[]> {
  const { data } = await apiClient.get<StandardResponse<ClusterWorker[]>>('/cluster/workers')
  return data.data
}

export async function restartWorker(nodeId: string): Promise<void> {
  await apiClient.post('/cluster/restart-worker', { node_id: nodeId })
}
