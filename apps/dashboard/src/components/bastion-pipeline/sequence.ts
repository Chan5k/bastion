/** Presentation timings and sample values; never telemetry or coverage guarantees. */
export const stages = [
  {
    label: 'Receive',
    duration: 1400,
    title: 'Your plugin. Before protection.',
    description: 'A normal JAR enters the pipeline. Your original artifact stays intact.',
  },
  {
    label: 'Analyze',
    duration: 2400,
    title: 'Understand before transforming.',
    description: 'Map bytecode, references, reflection, resources and Minecraft entry points.',
  },
  {
    label: 'Plan',
    duration: 2400,
    title: 'Protection follows compatibility.',
    description:
      'Eligible methods receive deeper protection. Sensitive boundaries take a conservative path.',
  },
  {
    label: 'Protect',
    duration: 2600,
    title: 'One plan. Multiple protection layers.',
    description:
      'Identifiers, strings, control flow and eligible resources are transformed. Only selected methods enter the VM.',
  },
  {
    label: 'Diversify',
    duration: 1600,
    title: 'Same strategy. Different structure.',
    description: 'Build seeds diversify identifiers and supported transformations across releases.',
  },
  {
    label: 'Reject',
    duration: 1400,
    title: 'A failed test stops the release.',
    description:
      'In this example, a renamed class fails the Paper load test. The candidate is held back.',
  },
  {
    label: 'Recover',
    duration: 1800,
    title: 'Roll back the risky rename.',
    description:
      'Bastion restores the affected class name, rebuilds in isolation and runs the load test again.',
  },
  {
    label: 'Verify',
    duration: 1400,
    title: 'Check the rebuilt artifact.',
    description:
      'Bytecode verification and an optional Paper load test provide evidence before delivery.',
  },
  {
    label: 'Seal',
    duration: 1200,
    title: 'Protection stays with the release.',
    description:
      'Configured integrity checks and project-bound licensing are included and checked with the build.',
  },
  {
    label: 'Deliver',
    duration: 2800,
    title: 'A hardened JAR. Ready to inspect.',
    description:
      'Download the protected artifact, coverage report and private mapping. Results depend on your profile and code.',
  },
] as const;

export const cycleDuration = stages.reduce((total, stage) => total + stage.duration, 0);
export function stageAt(elapsed: number) {
  let boundary = 0;
  const position = ((elapsed % cycleDuration) + cycleDuration) % cycleDuration;
  return stages.findIndex((stage) => {
    boundary += stage.duration;
    return position < boundary;
  });
}
export function stageStart(index: number) {
  return stages.slice(0, index).reduce((total, stage) => total + stage.duration, 0);
}
