import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api } from "@/lib/api"

export function useAgentActions(
  wsId: string,
  pId: string,
  agentId: string,
  agentName: string,
  opts?: { onKillSuccess?: () => void },
) {
  const qc = useQueryClient()

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["agents", wsId, pId] })
    qc.invalidateQueries({ queryKey: ["agents-stats", wsId] })
  }

  const kill       = useMutation({ mutationFn: () => api.agents.kill(wsId, pId, agentId),       onSuccess: () => { toast.success(`${agentName} killed`);      invalidate(); opts?.onKillSuccess?.() }, onError: (e: Error) => toast.error(e.message) })
  const rotate     = useMutation({ mutationFn: () => api.agents.rotate(wsId, pId, agentId),     onSuccess: () => { toast.success("Credentials rotated");      invalidate() },                             onError: (e: Error) => toast.error(e.message) })
  const suspend    = useMutation({ mutationFn: () => api.agents.suspend(wsId, pId, agentId),    onSuccess: () => { toast.success(`${agentName} suspended`);   invalidate() },                             onError: (e: Error) => toast.error(e.message) })
  const activate   = useMutation({ mutationFn: () => api.agents.activate(wsId, pId, agentId),   onSuccess: () => { toast.success(`${agentName} activated`);   invalidate() },                             onError: (e: Error) => toast.error(e.message) })
  const quarantine = useMutation({ mutationFn: () => api.agents.quarantine(wsId, pId, agentId), onSuccess: () => { toast.success(`${agentName} quarantined`); invalidate() },                             onError: (e: Error) => toast.error(e.message) })

  const anyPending = kill.isPending || rotate.isPending || suspend.isPending || activate.isPending || quarantine.isPending

  return { kill, rotate, suspend, activate, quarantine, anyPending }
}
