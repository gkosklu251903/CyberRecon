import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Loader } from '@/components/ui/Loader'
import { Badge } from '@/components/ui/Badge'
import { useCancelWorkflow, useResumeWorkflow, useRunWorkflow, useWorkflowStatus } from '@/hooks/useWorkflow'
import { useAuthStore, hasAtLeastRole } from '@/store/authStore'
import { formatDateTime, formatDuration } from '@/utils/format'
import type { WorkflowStepStatus } from '@/types/api'

const STEP_TONE: Record<WorkflowStepStatus, 'success' | 'info' | 'critical' | 'neutral'> = {
  COMPLETED: 'success',
  RUNNING: 'info',
  FAILED: 'critical',
  SKIPPED: 'neutral',
  CANCELLED: 'neutral',
  NOT_STARTED: 'neutral',
}

interface RunFormValues {
  target: string
  reportFormats: string
  offline: boolean
}

export function WorkflowPage() {
  const role = useAuthStore((state) => state.role)
  const canOperate = hasAtLeastRole(role, 'ANALYST')

  const [activeTarget, setActiveTarget] = useState('')
  const statusQuery = useWorkflowStatus(activeTarget || undefined)
  const runWorkflow = useRunWorkflow()
  const resumeWorkflow = useResumeWorkflow()
  const cancelWorkflow = useCancelWorkflow()

  const { register, handleSubmit, watch } = useForm<RunFormValues>({
    defaultValues: { target: '', reportFormats: 'json', offline: true },
  })
  const watchedTarget = watch('target')

  const onSubmit = (values: RunFormValues) => {
    if (!values.target.trim()) return
    runWorkflow.mutate(
      { target: values.target.trim(), report_formats: values.reportFormats, offline: values.offline },
      { onSuccess: () => setActiveTarget(values.target.trim()) },
    )
  }

  const state = statusQuery.data
  const steps = state ? Object.values(state.steps) : []

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">Workflow</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Recon → Technology → Secrets → Vulnerabilities → Privilege → Decision → Report
        </p>
      </div>

      <Card title="Run workflow">
        <form onSubmit={handleSubmit(onSubmit)} className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-48">
            <label htmlFor="workflow-target" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              Target
            </label>
            <input
              id="workflow-target"
              {...register('target', { required: true })}
              placeholder="example.com"
              className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="workflow-report-formats" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              Report formats
            </label>
            <input
              id="workflow-report-formats"
              {...register('reportFormats')}
              className="focus-ring w-36 rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            />
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-300 pb-2.5">
            <input type="checkbox" {...register('offline')} className="rounded" />
            Offline
          </label>
          <Button type="submit" isLoading={runWorkflow.isPending} disabled={!canOperate}>
            Run
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={!watchedTarget}
            onClick={() => setActiveTarget(watchedTarget.trim())}
          >
            Load status
          </Button>
        </form>
        {!canOperate && (
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
            Signed in as {role}: running/resuming/cancelling a workflow requires the ANALYST role or higher.
          </p>
        )}
      </Card>

      {activeTarget && (
        <Card
          title={`Status: ${activeTarget}`}
          action={
            canOperate && (
              <div className="flex gap-2">
                <Button size="sm" variant="secondary" onClick={() => resumeWorkflow.mutate(activeTarget)}>
                  Resume
                </Button>
                <Button size="sm" variant="danger" onClick={() => cancelWorkflow.mutate(activeTarget)}>
                  Cancel
                </Button>
              </div>
            )
          }
        >
          {statusQuery.isLoading ? (
            <Loader />
          ) : statusQuery.isError ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">No workflow checkpoint found for this target yet.</p>
          ) : (
            state && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-3 text-sm text-slate-600 dark:text-slate-300">
                  <Badge tone={STEP_TONE[state.status] ?? 'neutral'}>{state.status}</Badge>
                  <span>Started {formatDateTime(state.started_at)}</span>
                  {state.finished_at && <span>Finished {formatDateTime(state.finished_at)}</span>}
                </div>
                <ol className="flex flex-wrap gap-2">
                  {steps.map((step) => (
                    <li
                      key={step.id}
                      className="flex-1 min-w-40 rounded-lg border border-border-light dark:border-border-dark p-3"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="text-sm font-medium text-slate-800 dark:text-slate-100">{step.name}</span>
                        <Badge tone={STEP_TONE[step.status] ?? 'neutral'}>{step.status}</Badge>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        {formatDuration(step.duration_seconds)}
                        {step.error ? ` — ${step.error}` : ''}
                      </p>
                    </li>
                  ))}
                </ol>
              </div>
            )
          )}
        </Card>
      )}
    </div>
  )
}
