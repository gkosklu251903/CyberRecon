import { useQuery } from '@tanstack/react-query'
import * as reportsApi from '@/api/reports'

export function useReports() {
  return useQuery({ queryKey: ['reports'], queryFn: reportsApi.listReports })
}

export function useReport(reportId: string | undefined) {
  return useQuery({
    queryKey: ['report', reportId],
    queryFn: () => reportsApi.getReport(reportId as string),
    enabled: Boolean(reportId),
  })
}
