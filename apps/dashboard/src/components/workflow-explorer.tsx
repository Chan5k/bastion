'use client';

import { useState } from 'react';
import dynamic from 'next/dynamic';
import { ChevronDown } from 'lucide-react';

const Explorer = dynamic(
  () => import('./bastion-pipeline/bastion-pipeline').then((module) => module.BastionPipeline),
  {
    loading: () => (
      <p className="loading-state state-message" role="status">
        Loading pipeline explorer…
      </p>
    ),
  },
);

export function WorkflowExplorer() {
  const [open, setOpen] = useState(false);
  return (
    <div className="workflow-explorer">
      <button
        className="btn"
        aria-expanded={open}
        aria-controls="pipeline-explorer"
        onClick={() => setOpen((value) => !value)}
      >
        Explore the protection engine
        <ChevronDown size={15} aria-hidden="true" />
      </button>
      <div id="pipeline-explorer">{open && <Explorer />}</div>
    </div>
  );
}
