'use client';

import { BrandMark } from '@/components/brand';
import { stages } from './sequence';
import { usePipelineSequence } from './use-pipeline-sequence';
import styles from './pipeline.module.css';

const modules = [
  {
    name: 'Identifiers',
    input: 'PlayerManager',
    output: 'aK · q()',
    detail: 'Renames eligible classes and members while respecting keep rules.',
  },
  {
    name: 'Strings',
    input: '"Invalid license"',
    output: '8F 2A 91 C4 …',
    detail: 'Protects eligible constants using build-specific transformations.',
  },
  {
    name: 'Control flow',
    input: 'A → B → C',
    output: 'A → D ⇢ B ↳ C',
    detail: 'Restructures eligible execution paths with bytecode safety checks.',
  },
  {
    name: 'Bastion VM',
    input: 'Selected bytecode',
    output: 'VM instructions',
    detail: 'Translates selected compatible methods into virtual instructions.',
  },
  {
    name: 'Resources',
    input: 'Eligible assets',
    output: 'Protected blocks',
    detail: 'Protects eligible assets. Server-read descriptors and resources stay usable.',
  },
  {
    name: 'Fingerprints',
    input: 'Build metadata',
    output: 'Optional traces removed',
    detail: 'Minimizes optional metadata; preserves legal notices and runtime requirements.',
  },
];

function Artifact({ output, complete }: { output?: boolean; complete?: boolean }) {
  return (
    <aside
      className={`${styles.artifact} ${output ? styles.output : styles.input}`}
      data-complete={complete}
    >
      <span className={styles.label}>
        {output ? '02 / Output artifact' : '01 / Original artifact'}
      </span>
      <div className={styles.jar} aria-hidden="true">
        <svg viewBox="0 0 80 92" fill="none">
          <path d="M14 2h36l16 16v70H14z" />
          <path d="M50 2v18h16M37 4v9m0 5v9m0 5v9" />
          <rect x="31" y="43" width="12" height="14" rx="2" />
        </svg>
        <span>{output ? '✓' : 'JAR'}</span>
      </div>
      <h3>
        {output ? (
          <>
            plugin-
            <wbr />
            protected.jar
          </>
        ) : (
          'plugin.jar'
        )}
      </h3>
      {output ? (
        <ul className={styles.artifactList}>
          {[
            'Identifiers protected',
            'Strings protected',
            'Control flow hardened',
            'Selected methods in VM',
            'Eligible assets protected',
            'Integrity & licensing',
            'Paper load-tested',
          ].map((item) => (
            <li key={item}>
              <span>{complete ? '✓' : '·'}</span>
              {item}
            </li>
          ))}
        </ul>
      ) : (
        <>
          <dl className={styles.counts}>
            <div>
              <dt>Classes</dt>
              <dd>184</dd>
            </div>
            <div>
              <dt>Methods</dt>
              <dd>1,429</dd>
            </div>
            <div>
              <dt>Strings</dt>
              <dd>842</dd>
            </div>
          </dl>
          <p className={styles.raw}>
            Readable identifiers
            <br />
            Plain strings
            <br />
            Original resources
          </p>
        </>
      )}
      <span className={styles.artifactStatus}>
        {output
          ? complete
            ? '✓ Protection complete'
            : 'Awaiting verification'
          : 'Unprotected / demo'}
      </span>
    </aside>
  );
}

function AnalysisGraph({ stage }: { stage: number }) {
  return (
    <div className={styles.analysis} data-planned={stage >= 2}>
      <div className={styles.rackLabel}>
        <span>01 / Reference map</span>
        <b>
          {stage < 1
            ? 'Awaiting JAR'
            : stage === 1
              ? 'Scanning bytecode…'
              : 'Protection plan generated'}
        </b>
      </div>
      <div className={styles.graph}>
        <svg
          className={styles.graphLines}
          viewBox="0 0 600 106"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <path d="M300 0v20M85 51V20h430v31M300 20v31M85 80v24h430V80M300 80v26" />
          <path className={styles.graphSignal} d="M300 0v20H85v60m215-60v60m0-60h215v60" />
        </svg>
        {[
          ['PlayerManager', 'CFG + strings + rename'],
          ['RewardEngine', 'Eligible methods → VM'],
          ['ReflectionBridge', 'Conservative / VM bypass'],
        ].map(([name, plan], index) => (
          <div className={styles.node} key={name} data-sensitive={index === 2}>
            <span>{name}</span>
            <small>
              {stage >= 2
                ? plan
                : ['Mapping references', 'Checking VM eligibility', 'Detecting reflection'][index]}
            </small>
          </div>
        ))}
      </div>
      <div className={styles.scanTrack}>
        <i />
      </div>
    </div>
  );
}

function ProtectionLanes({ stage }: { stage: number }) {
  return (
    <div className={styles.lanes} data-transformed={stage >= 3}>
      {modules.map((module, index) => (
        <div className={styles.module} key={module.name}>
          <details className={styles.moduleHelp}>
            <summary>
              <span className={styles.moduleNumber}>0{index + 1}</span>
              {module.name}
              <span className={styles.helpIcon}>+</span>
            </summary>
            <p>{module.detail}</p>
          </details>
          <div className={styles.transformation}>
            <span>{module.input}</span>
            <b aria-hidden="true">→</b>
            <code>{stage >= 3 ? module.output : 'Pending'}</code>
          </div>
          {index === 3 && (
            <div className={styles.bypass}>
              <span aria-hidden="true">↳</span> Reflection-sensitive methods bypass VM
            </div>
          )}
          <i className={styles.laneSignal} aria-hidden="true" />
        </div>
      ))}
    </div>
  );
}

function Verification({ stage }: { stage: number }) {
  const failed = stage === 5;
  const recovering = stage === 6;
  return (
    <div
      className={styles.verification}
      data-status={
        failed ? 'failed' : recovering ? 'recovering' : stage >= 7 ? 'passed' : 'waiting'
      }
    >
      <div className={styles.rackLabel}>
        <span>03 / Verification gate</span>
        <b>
          {failed
            ? '✕ Candidate rejected'
            : recovering
              ? '↶ Automatic rollback'
              : stage >= 7
                ? '✓ Rebuilt artifact passed'
                : 'Release held until verified'}
        </b>
      </div>
      <div className={styles.checks}>
        {['Bytecode', 'Frames', 'JVM', 'Paper test¹'].map((check, index) => (
          <span key={check}>
            <i>
              {stage >= 7 || (stage >= 5 && index < 3) ? '✓' : failed && index === 3 ? '×' : '·'}
            </i>
            {check}
          </span>
        ))}
      </div>
      <div className={styles.recovery}>
        <span className={styles.recoveryPath}>
          <code>{stage >= 6 ? 'ReflectionBridge' : 'rB.class'}</code>
          <span aria-hidden="true">{recovering ? '↶' : '→'}</span>
          <b>
            {failed
              ? 'Class lookup failed'
              : recovering
                ? 'Name restored · rebuilding'
                : stage >= 7
                  ? 'Load test passed'
                  : 'Compatibility checkpoint'}
          </b>
        </span>
        <svg viewBox="0 0 440 15" preserveAspectRatio="none" aria-hidden="true">
          <path d="M435 0v10H5V0m-4 4 4-4 4 4" />
        </svg>
      </div>
    </div>
  );
}

export function BastionPipeline() {
  const { root, stage, running, paused, reduced, select, toggle } = usePipelineSequence();
  const transformed = stage >= 3;
  return (
    <section
      id="engine-workflow"
      ref={root}
      className={`landing-section ${styles.section}`}
      aria-labelledby="pipeline-heading"
      data-stage={stage}
      data-running={running}
      data-reduced={reduced}
    >
      <div className="landing-container">
        <header className={styles.heading}>
          <div>
            <div className="landing-kicker">How Bastion works</div>
            <h2 id="pipeline-heading">
              From readable JAR
              <br />
              to <em>hardened artifact.</em>
            </h2>
          </div>
          <p>
            Understand the code. Protect it intelligently. Check the result.
            <br />
            <span>A closer look inside the Bastion engine.</span>
          </p>
        </header>
        <div className={styles.console}>
          <div className={styles.consoleBar}>
            <span>
              <i /> BASTION / ENGINE INSPECTOR
            </span>
            <span className={styles.demo}>Illustrative build · sample data</span>
          </div>
          <div className={styles.machine}>
            <Artifact />
            <div className={styles.transportIn} aria-hidden="true">
              <i />
              <span>JAR</span>
            </div>
            <div className={styles.engine}>
              <header className={styles.engineHeader}>
                <BrandMark className={styles.mark} />
                <div>
                  <h3>Bastion Engine</h3>
                  <span>Compatibility-aware protection</span>
                </div>
                <div className={styles.engineState}>
                  <i />
                  {stage === 9 ? 'COMPLETE' : stage === 0 ? 'READY' : 'PROCESSING'}
                </div>
              </header>
              <AnalysisGraph stage={stage} />
              <div className={styles.rackLabel}>
                <span>02 / Transformation lanes</span>
                <b>{stage >= 3 ? 'Selected by protection plan' : 'Waiting for analysis'}</b>
              </div>
              <ProtectionLanes stage={stage} />
              <div className={styles.seed} data-diversified={stage >= 4}>
                <span>
                  BUILD SEED <code>{stage >= 4 ? 'BAS-C82E103F74A9' : 'BAS-A71F92D084B6'}</code>
                </span>
                <span>
                  <small>{stage >= 4 ? 'BUILD B' : 'BUILD A'}</small>
                  <b>{stage >= 4 ? 'xp → z → VM-42' : 'aK → q → VM-17'}</b>
                </span>
              </div>
              <Verification stage={stage} />
              <div className={styles.seals} data-sealed={stage >= 8}>
                <span>
                  ◇ Integrity <b>{stage >= 8 ? '✓ Manifest checked' : 'Configured'}</b>
                </span>
                <span>
                  ◇ Licensing <b>{stage >= 8 ? '✓ Project-bound' : 'Configured'}</b>
                </span>
              </div>
            </div>
            <div className={styles.transportOut} aria-hidden="true">
              <i />
              <span>JAR</span>
            </div>
            <Artifact output complete={stage === 9} />
          </div>
          <div className={styles.codeStrip}>
            <span className={styles.label}>
              Illustrative Java / {transformed ? 'after' : 'before'}
            </span>
            <code>
              {transformed
                ? 'public boolean a(String b) { return q.d(b); }'
                : 'public boolean validateLicense(String key) { return licenseService.validate(key); }'}
            </code>
            <span>Selected eligible methods → VM instructions</span>
          </div>
          <div className={styles.narrative}>
            <span className={styles.stageNumber}>
              {String(stage + 1).padStart(2, '0')}
              <small> / 10</small>
            </span>
            <div>
              <h3>{stages[stage].title}</h3>
              <p>{stages[stage].description}</p>
            </div>
            {!reduced && (
              <button
                type="button"
                onClick={toggle}
                aria-label={paused ? 'Play pipeline animation' : 'Pause pipeline animation'}
              >
                {paused ? '▶ Play' : 'Ⅱ Pause'}
              </button>
            )}
          </div>
          {!reduced && (
            <div className={styles.controls} role="group" aria-label="Explore pipeline stages">
              {stages.map((item, index) => (
                <button
                  type="button"
                  key={item.label}
                  aria-pressed={stage === index}
                  onClick={() => select(index)}
                >
                  <span>{item.label}</span>
                  <i />
                </button>
              ))}
            </div>
          )}
        </div>
        <div className={styles.footnotes}>
          <p>
            <span>Intelligent protection.</span> Conservative where compatibility matters.
          </p>
          <p>
            Conceptual sequence, not a live build. Coverage varies by profile and code.
            <br />¹ Paper load testing is optional. A passing load test is not exhaustive runtime
            testing.
          </p>
        </div>
        <details className={styles.explanation}>
          <summary>
            Read the pipeline, step by step <span>+</span>
          </summary>
          <ol>
            {stages.map((item) => (
              <li key={item.label}>
                <strong>{item.label}.</strong> {item.description}
              </li>
            ))}
          </ol>
          <p>
            Diagrams, identifiers, instruction labels, timings and counts are illustrative.
            Integrity and licensing are configured layers, shown together here for clarity; this is
            not a literal order of engine passes. Failed bytecode verification can stop a build; the
            recovery example depicts the supported rename rollback path and does not imply every
            failure can be recovered.
          </p>
        </details>
      </div>
    </section>
  );
}
