import { useQuery } from '@tanstack/react-query'
import { listEvidence } from '@/api/evidence'

export function useEvidence() {
  return useQuery({ queryKey: ['evidence'], queryFn: () => listEvidence() })
}
