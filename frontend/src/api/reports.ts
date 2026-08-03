import { apiClient, apiUrl } from '@/api/client'
import type { Scan, StandardResponse } from '@/types/api'

export async function listReports(): Promise<Scan[]> {
  const { data } = await apiClient.get<StandardResponse<Scan[]>>('/reports')
  return data.data
}

export async function getReport(reportId: string): Promise<Scan> {
  const { data } = await apiClient.get<StandardResponse<Scan>>(`/reports/${reportId}`)
  return data.data
}

// For raw <a href> downloads (bypasses axios) - see api/client.ts's apiUrl().
export function reportDownloadUrl(reportId: string, fmt: 'json' | 'html' | 'pdf'): string {
  return apiUrl(`/reports/${reportId}/download?fmt=${fmt}`)
}
