import { apiClient } from '@/api/client'
import type { StandardResponse, SystemConfig, SystemInfo } from '@/types/api'

export async function getSystemInfo(): Promise<SystemInfo> {
  const { data } = await apiClient.get<StandardResponse<SystemInfo>>('/system/info')
  return data.data
}

export async function getSystemVersion(): Promise<{ cyberrecon_version: string; api_version: string }> {
  const { data } = await apiClient.get<StandardResponse<{ cyberrecon_version: string; api_version: string }>>(
    '/system/version',
  )
  return data.data
}

export async function getSystemConfig(): Promise<SystemConfig> {
  const { data } = await apiClient.get<StandardResponse<SystemConfig>>('/system/config')
  return data.data
}
