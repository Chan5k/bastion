# Bastion landing-page pipeline

## Reference redesign update (2026-10-07)

The existing engine explorer is now lazy-loaded by `workflow-explorer.tsx` inside
the landing page's `#workflow` section, with its own `#engine-workflow` identifier.
It uses the shared navy/blue design tokens and starts paused. The observer reads
the latest entry in each batch so rapid viewport changes cannot leave playback
stuck offscreen. Output list markers reserve equal space for both states.
Current redesign validation is recorded in `../../../design-review/REFERENCE-REDESIGN.md`;
the dated results below describe the original implementation.

Implemented in the existing Next.js dashboard landing page. The section follows the
supported-formats strip and precedes the platform feature details. It replaces the
old five-step workflow timeline and preserves the `#workflow` navigation target.

## Files

- `../../app/page.tsx`: section integration and removal of the old workflow.
- `bastion-pipeline.tsx`: persistent engine, artifacts, reference map, six protection
  lanes, verification/rename recovery, integrity/licensing, illustrative Java,
  playback controls, module explanations and semantic step-by-step description.
- `pipeline.module.css`: scoped styling using the landing palette and font tokens;
  stage-specific CSS/SVG motion and responsive compositions.
- `sequence.ts`: the ten presentation stages and 19-second cycle.
- `use-pipeline-sequence.ts`: pausable stage clock and lifecycle management.
- `sequence.test.ts`: clock boundaries, duration and recovery ordering.
- `../../../design-review/pipeline-check.cjs`: production-browser regression checks
  and screenshots, using the host Playwright runtime already used by this project.

## Animation and accessibility

The engine remains in place through the complete sequence. The reference graph
resolves into a selective plan; lane outputs transform; build identifiers change;
one sample rename fails a Paper load test; rollback restores its original name;
the rebuilt candidate passes; configured security layers and the final artifact
are shown. The outgoing build fades before the next example enters.

An IntersectionObserver defers the clock until the section reaches the viewport.
One timeout schedules each next stage boundary; there is no per-frame React state
or polling loop. Both the clock and CSS animations pause offscreen, while the
document is hidden, or when the visitor pauses playback. Cleanup disconnects the
observer, clears the timeout, and removes visibility and motion listeners.

There are no new dependencies, canvas/WebGL surfaces, network calls or telemetry.
Most motion uses transform/opacity; the small SVG reference/recovery paths also
animate stroke offsets. Stage text has reserved space to avoid layout shifts.

Desktop uses the full horizontal artifact/engine/artifact composition. Below
900px, artifacts become compact intake/output rows around the engine. Below 600px,
the graph and lanes become a vertical reading order with larger technical text;
controls wrap into two rows. Normal page scrolling is preserved.

Native buttons and details/summary controls support keyboard and touch. Focus is
visible. No live region repeatedly announces the automatic animation. All ten
steps have a semantic text alternative. Reduced motion presents the completed
pipeline with animation and transitions disabled, and hides playback controls.
The server-rendered/no-JavaScript default is also the completed representation.

## Capability basis and intentional limits

The public sequence is illustrative, not an exact ordering of worker passes.
Numbers, names, Java snippets, VM labels, seeds and timings are sample data, and
the interface says so. Coverage varies with the selected profile and input.

Repository evidence reviewed:

- `packages/minecraft-analyzer/src/protection-planner.ts`: compatibility-aware
  protection-layer selection and conservative fallbacks.
- `packages/minecraft-analyzer/src/reference-graph.ts` and `vm-scanner.ts`:
  reference/eligibility analysis.
- `packages/minecraft-analyzer/src/diversification.ts` and
  `workers/protection-worker/src/r8-runner.ts`: build seeds and identifier
  diversification.
- `workers/protection-worker/src/toolchain.ts`: implemented transforms, license
  injection, integrity generation/self-check, final bytecode verification,
  optional Minecraft load testing, isolated rename rollback/rebuild.
- `workers/protection-worker/src/artifact-fingerprint.ts`: conservative metadata
  minimization, preservation of runtime/legal resources and transactional fallback.

The proposed **VM-2 → VM-1 verification retry** is deliberately not advertised.
The verified recovery path is a risky **rename → restore original class name →
rebuild → repeat load test**. Failed bytecode verification can stop a build;
the UI does not promise every failure is recoverable. VM protection is selective.
Paper tests are explicitly optional and are not described as exhaustive runtime
proof. Licensing/integrity are configured layers, not universal default results.
Resource and fingerprint lanes do not imply deletion/encryption of server-read,
runtime-required or legally required metadata. No cryptographic uniqueness or
universal protection coverage guarantees are made.

## Validation (2026-09-13)

- Dashboard TypeScript check: passed.
- Dashboard lint command: completed successfully. Existing configuration excludes
  `apps/dashboard/**`, and Next reports its ESLint plugin is missing; this command
  is not comprehensive TSX lint coverage. TypeScript and the production build
  validate the new component.
- Full repository Vitest run: **51 files passed, 5 skipped; 320 tests passed,
  5 skipped**. The three new sequence tests also passed on a final focused run.
- Dashboard production build: passed; all 40 static pages generated. The landing
  route is reported as 6.06 kB, 117 kB first-load JS (including shared code).
- Production Edge/Chromium checks at **1440, 1024, 768, 390 and 320px**: no horizontal
  overflow; **0px section/engine height variation** across all ten stages.
- Automatic cycle visits all ten stages and returns to the beginning. Manual
  pause, offscreen pause, document visibility, keyboard module help, reduced-motion
  changes, semantic step count and navigation/unmount checks passed.
- No page errors or long tasks were recorded during the observed full cycle.
  This is a bounded headless browser check on this host, not a device benchmark.

Screenshots and machine-readable results: `artifacts/pipeline-review/` at the
repository root. Build and full-test logs: `artifacts/pipeline-build.log` and
`artifacts/pipeline-test-suite.log`.

Re-run browser checks after a production build with the dashboard running on
port 3000: `node apps/dashboard/design-review/pipeline-check.cjs`.
