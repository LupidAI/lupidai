"use client";

interface Props {
  workspace: string;
  project?: string;
  fleet?: string;
  endpoint?: string;
}

const PILL = "px-1.5 py-0.5 rounded bg-muted text-xs";

function Sep() {
  return <span className="text-muted-foreground mx-1">›</span>;
}

export function ScopeBreadcrumb({ workspace, project, fleet, endpoint }: Props) {
  return (
    <div className="flex items-center flex-wrap text-xs">
      <span className={PILL}>📁 {workspace}</span>
      {!project && !fleet && !endpoint && (
        <>
          <Sep />
          <span className="italic text-amber-700 text-xs">
            — workspace scope
          </span>
        </>
      )}
      {project && (
        <>
          <Sep />
          <span className={PILL}>📦 {project}</span>
        </>
      )}
      {project && !fleet && !endpoint && (
        <>
          <Sep />
          <span className="italic text-amber-700 text-xs">— project scope</span>
        </>
      )}
      {fleet && (
        <>
          <Sep />
          <span className={PILL}>🚀 {fleet}</span>
        </>
      )}
      {endpoint && (
        <>
          <Sep />
          <span className={PILL}>💻 {endpoint}</span>
        </>
      )}
    </div>
  );
}
