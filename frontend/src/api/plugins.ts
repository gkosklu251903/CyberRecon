import { apiClient } from '@/api/client'
import type { Plugin, StandardResponse } from '@/types/api'

export async function listPlugins(): Promise<Plugin[]> {
  const { data } = await apiClient.get<StandardResponse<Plugin[]>>('/plugins')
  return data.data
}

export async function getPlugin(name: string): Promise<Plugin> {
  const { data } = await apiClient.get<StandardResponse<Plugin>>(`/plugins/${name}`)
  return data.data
}

export async function enablePlugin(name: string): Promise<void> {
  await apiClient.post('/plugins/enable', null, { params: { name } })
}

export async function disablePlugin(name: string): Promise<void> {
  await apiClient.post('/plugins/disable', null, { params: { name } })
}
