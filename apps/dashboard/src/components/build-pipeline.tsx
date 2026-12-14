import { Check, Circle, LoaderCircle, Minus, X } from 'lucide-react';

export type StageState = 'pending' | 'active' | 'complete' | 'failed' | 'skipped';
export type PipelineStage = { label: string; state: StageState; detail?: string };

export function BuildPipeline({
  stages,
  compact = false,
}: {
  stages: PipelineStage[];
  compact?: boolean;
}) {
  return (
    <ol
      className={`build-pipeline ${compact ? 'pipeline-compact' : ''}`}
      aria-label="Build progress"
    >
      {stages.map((stage, i) => {
        const Icon =
          stage.state === 'complete'
            ? Check
            : stage.state === 'failed'
              ? X
              : stage.state === 'active'
                ? LoaderCircle
                : stage.state === 'skipped'
                  ? Minus
                  : Circle;
        return (
          <li
            key={`${stage.label}-${i}`}
            className={`pipeline-step step-${stage.state}`}
            aria-current={stage.state === 'active' ? 'step' : undefined}
          >
            <span className="pipeline-node">
              <Icon size={14} strokeWidth={2} aria-hidden="true" />
            </span>
            <span className="pipeline-label">{stage.label}</span>
            <span className="pipeline-detail">{stage.detail ?? stage.state}</span>
            <span className="sr-only">{stage.detail ? `, ${stage.state}` : ''}</span>
          </li>
        );
      })}
    </ol>
  );
}
