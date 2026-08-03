import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as workflowApi from '@/api/workflow'
import type { WorkflowRunPayload } from '@/api/workflow'
import { notifyError, notifySuccess } from '@/store/notificationStore'
import { apiErrorMessage } from '@/api/client'

const ACTIVE_WORKFLOW_STATUSES = new Set(['RUNNING', 'NOT_STARTED'])

export function useWorkflowStatus(target: string | undefined) {
  return useQuery({
    queryKey: ['workflow-status', target],
    queryFn: () => workflowApi.getWorkflowStatus(target as string),
    enabled: Boolean(target),
    retry: false,
    refetchInterval: (q) => (q.state.data && ACTIVE_WORKFLOW_STATUSES.has(q.state.data.status) ? 2500 : false),
  })
}

export function useRunWorkflow() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: WorkflowRunPayload) => workflowApi.runWorkflow(payload),
    onSuccess: (data) => {
      notifySuccess(`Workflow started for ${data.target}`)
      queryClient.invalidateQueries({ queryKey: ['workflow-status', data.target] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not start workflow')),
  })
}

export function useResumeWorkflow() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (target: string) => workflowApi.resumeWorkflow(target),
    onSuccess: (data) => {
      notifySuccess(`Workflow resuming for ${data.target}`)
      queryClient.invalidateQueries({ queryKey: ['workflow-status', data.target] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not resume workflow')),
  })
}

export function useCancelWorkflow() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (target: string) => workflowApi.cancelWorkflow(target),
    onSuccess: (data) => {
      notifySuccess(`Cancellation requested for ${data.target}`)
      queryClient.invalidateQueries({ queryKey: ['workflow-status', data.target] })
    },
    onError: (error) => notifyError(apiErrorMessage(error, 'Could not cancel workflow')),
  })
}
