// Ders 49 added a real GET /evidence endpoint (dashboard/routers/evidence.py) backed by
// database/models/evidence.py's table - this replaces the Ders 47/48 workaround that
// re-downloaded every completed scan's report.json client-side to reconstruct the same
// list (see [[project_ders48_dashboard]]).
import { apiClient } from '@/api/client'
import type { EvidenceRow, StandardResponse } from '@/types/api'

export interface EvidenceFilters {
  type?: string
  severity?: string
  scan_id?: string
}

export async function listEvidence(filters: EvidenceFilters = {}): Promise<EvidenceRow[]> {
  const { data } = await apiClient.get<StandardResponse<EvidenceRow[]>>('/evidence', { params: filters })
  return data.data
}

export function confidenceBucket(confidence: number): 'LOW' | 'MEDIUM' | 'HIGH' {
  if (confidence >= 0.7) return 'HIGH'
  if (confidence >= 0.4) return 'MEDIUM'
  return 'LOW'
}
