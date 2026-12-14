import { describe, it, expect } from 'vitest';
import {
  importArtifact,
  analyze,
  verifySelective,
  validateEvidence,
  solveConstraints,
  type Constraint,
} from './index.js';
import { fixtureZip } from '../../sentinel/src/test-zip.js';
describe('selective SMT verification', () => {
  it('solves numeric, null and string contradictions with bounded Z3 queries', async () => {
    for (const constraints of [
      [
        { variable: 'x', domain: 'int32', op: 'ge', value: 3 },
        { variable: 'x', domain: 'int32', op: 'lt', value: 3 },
      ],
      [
        { variable: 'x', domain: 'reference', op: 'eq', value: null },
        { variable: 'x', domain: 'string', op: 'prefix', value: 'safe' },
      ],
      [
        { variable: 'x', domain: 'string', op: 'eq', value: 'abc' },
        { variable: 'x', domain: 'string', op: 'not_contains', value: 'b' },
      ],
    ] as Constraint[][])
      expect((await solveConstraints(constraints)).state).toBe('unsat');
    expect(
      (await solveConstraints([{ variable: 'x', domain: 'string', op: 'prefix', value: 'a"\\' }]))
        .state,
    ).toBe('sat');
    expect(
      (await solveConstraints([{ variable: 'x', domain: 'string', op: 'length_lt', value: 3 }]))
        .state,
    ).toBe('unknown');
    expect((await solveConstraints([], 250, AbortSignal.abort())).reason).toBe('cancelled');
  }, 30000);
  it('links solver checks to exact graph conditions without promoting or hiding findings', async () => {
    const program = await importArtifact(
      fixtureZip([
        {
          name: 'Fixture.java',
          body: 'import java.sql.*;class Fixture{void run(Statement s,String x)throws Exception{if(x.equals("fixed")&&!x.contains("ix"))s.executeQuery(System.getenv("INPUT"));}}',
        },
      ]),
      { kind: 'source' },
    );
    const original = analyze(program),
      report = await verifySelective(original, program);
    expect(report.findings).toEqual(original.findings);
    expect(report.constraintChecks?.[0]?.state).toBe('unsat');
    expect(() => validateEvidence(report, program)).not.toThrow();
    const tampered = structuredClone(report);
    tampered.constraintChecks![0]!.constraints[0]!.variable = 'invented';
    expect(() => validateEvidence(tampered, program)).toThrow('symbolic_evidence_mismatch');
  }, 30000);
});
