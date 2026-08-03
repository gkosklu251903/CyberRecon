import { apiClient } from '@/api/client'
import type { StandardResponse, WorkflowState } from '@/types/api'

export interface WorkflowRunPayload {
  target: string
  ports?: string
  port_range?: string
  report_formats?: string
  offline?: boolean
}

export async function runWorkflow(payload: WorkflowRunPayload): Promise<{ target: string; status: string }> {
  const { data } = await apiClient.post<StandardResponse<{ target: string; status: string }>>('/workflow/run', payload)
  return data.data
}

export async function getWorkflowStatus(target: string): Promise<WorkflowState> {
  const { data } = await apiClient.get<StandardResponse<WorkflowState>>('/workflow/status', { params: { target } })
  return data.data
}

export async function resumeWorkflow(target: string): Promise<{ target: string; status: string }> {
  const { data } = await apiClient.post<StandardResponse<{ target: string; status: string }>>('/workflow/resume', { target })
  return data.data
}

export async function cancelWorkflow(target: string): Promise<{ target: string; status: string }> {
  const { data } = await apiClient.post<StandardResponse<{ target: string; status: string }>>('/workflow/cancel', { target })
  return data.data
}
