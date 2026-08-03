import { apiClient, apiUrl } from '@/api/client'
import type { DashboardSettings, Scan, Stats } from '@/types/api'

export interface CreateScanPayload {
  target: string
  profile?: string
  ports?: string
  port_range?: string
}

export async function createScan(payload: CreateScanPayload): Promise<{ id: string; status: string }> {
  const { data } = await apiClient.post('/api/scan', payload)
  return data
}

export async function listScans(query?: string): Promise<Scan[]> {
  const { data } = await apiClient.get<Scan[]>('/api/scans', { params: query ? { q: query } : undefined })
  return data
}

export async function getScan(scanId: string): Promise<Scan> {
  const { data } = await apiClient.get<Scan>(`/api/scan/${scanId}`)
  return data
}

export async function deleteScan(scanId: string): Promise<{ id: string; status: string }> {
  const { data } = await apiClient.delete(`/api/scan/${scanId}`)
  return data
}

export async function getStats(): Promise<Stats> {
  const { data } = await apiClient.get<Stats>('/api/stats')
  return data
}

export async function getDashboardSettings(): Promise<DashboardSettings> {
  const { data } = await apiClient.get<DashboardSettings>('/api/settings')
  return data
}

export async function updateDashboardSettings(payload: Partial<DashboardSettings>): Promise<DashboardSettings> {
  const { data } = await apiClient.post<DashboardSettings>('/api/settings', payload)
  return data
}

function scanReportPath(scanId: string, fmt: 'json' | 'html' | 'pdf', download = false): string {
  return `/api/scan/${scanId}/report/${fmt}${download ? '?download=true' : ''}`
}

// For raw <a href> downloads (bypasses axios) - resolved through the same proxy/base
// URL axios uses, so it works whether the API is reached via the dev proxy or a
// configured absolute apiBaseUrl.
export function scanReportDownloadUrl(scanId: string, fmt: 'json' | 'html' | 'pdf', download = false): string {
  return apiUrl(scanReportPath(scanId, fmt, download))
}
