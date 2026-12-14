import { describe, it, expect } from 'vitest';
import { fixtureZip } from '../../sentinel/src/test-zip.js';
import { importArtifact, analyze, validateEvidence, decodeWire } from './index.js';

async function scan(body: string) {
  const program = await importArtifact(fixtureZip([{ name: 'Fixture.java', body }]), {
    kind: 'source',
  });
  expect(program.unknowns.some((x) => x.startsWith('source_compilation_failed'))).toBe(false);
  return { program, report: analyze(program) };
}
describe('production correctness regressions', () => {
  it('distinguishes JVM metadata from custom configuration properties', async () => {
    const { report } = await scan(
      'import java.sql.*;class Fixture{void platform()throws Exception{new java.io.FileInputStream(System.getProperty("user.dir")+"/fixed.txt");}void custom(Statement s)throws Exception{s.executeQuery(System.getProperty("app.query"));}}',
    );
    expect(report.findings.some((f) => f.location.method.startsWith('Fixture.platform'))).toBe(
      false,
    );
    expect(report.findings.some((f) => f.location.method.startsWith('Fixture.custom'))).toBe(true);
  });
  it('propagates array contents into process environment arguments', async () => {
    const { report } = await scan(
      `class Fixture {void run()throws Exception{String[] env={System.getenv("INPUT")};Runtime.getRuntime().exec("fixed",env);}}`,
    );
    expect(report.findings.some((f) => f.cwe === 'CWE-78')).toBe(true);
  }, 60000);
  it('models map keys, list removal and constant switches without treating all elements as tainted', async () => {
    const { report } = await scan(`import java.sql.*;import java.util.*;class Fixture {
      void mapSafe(Statement s)throws Exception{Map<String,String> m=new HashMap<>();m.put("safe","constant");m.put("bad",System.getenv("INPUT"));s.executeQuery(m.get("safe"));}
      void mapBad(Statement s)throws Exception{Map<String,String> m=new HashMap<>();m.put("bad",System.getenv("INPUT"));s.executeQuery(m.get("bad"));}
      void listSafe(Statement s)throws Exception{List<String> l=new ArrayList<>();l.add("a");l.add(System.getenv("INPUT"));l.add("b");l.remove(0);s.executeQuery(l.get(1));}
      void listBad(Statement s)throws Exception{List<String> l=new ArrayList<>();l.add(System.getenv("INPUT"));s.executeQuery(l.get(0));}
      void switchSafe(Statement s)throws Exception{String v;int key="ABC".charAt(1);switch(key){case 'A':v=System.getenv("INPUT");break;case 'B':v="constant";break;default:v="fixed";}s.executeQuery(v);}
    }`);
    const names = report.findings.map((f) => f.location.method);
    expect(names).toContain('Fixture.mapBad(Ljava/sql/Statement;)V');
    expect(names).toContain('Fixture.listBad(Ljava/sql/Statement;)V');
    expect(names.some((n) => /Fixture\.(mapSafe|listSafe|switchSafe)/.test(n))).toBe(false);
  }, 60000);
  it('binds SAM arguments and captured variables to actual lambda implementations', async () => {
    const { program, report } =
      await scan(`import java.sql.*;import java.util.function.*;class Fixture {
      void argument(Statement s)throws Exception{Function<String,String> f=x->x;s.executeQuery(f.apply(System.getenv("INPUT")));}
      void captured(Statement s)throws Exception{String value=System.getenv("INPUT");Supplier<String> f=()->value;s.executeQuery(f.get());}
      void fixed(Statement s)throws Exception{Function<String,String> f=x->"fixed";s.executeQuery(f.apply(System.getenv("INPUT")));}
    }`);
    expect(report.findings.filter((f) => f.cwe === 'CWE-89').map((f) => f.location.method)).toEqual(
      expect.arrayContaining([
        'Fixture.argument(Ljava/sql/Statement;)V',
        'Fixture.captured(Ljava/sql/Statement;)V',
      ]),
    );
    expect(report.findings.some((f) => f.location.method.startsWith('Fixture.fixed'))).toBe(false);
    expect(() => validateEvidence(report, program)).not.toThrow();
  }, 60000);
  it('distinguishes separately allocated objects and arrays', async () => {
    const { report } = await scan(`import java.sql.*;class Fixture {static class Box {String value;}
      void safe(Statement s)throws Exception{Box a=new Box(),b=new Box();a.value=System.getenv("INPUT");s.executeQuery(b.value);}
      void bad(Statement s)throws Exception{Box a=new Box();a.value=System.getenv("INPUT");s.executeQuery(a.value);}
      void safeArray(Statement s)throws Exception{String[] a=new String[1],b=new String[1];a[0]=System.getenv("INPUT");s.executeQuery(b[0]);}
    }`);
    expect(report.findings.map((f) => f.location.method)).toContain(
      'Fixture.bad(Ljava/sql/Statement;)V',
    );
    expect(report.findings.some((f) => f.location.method.startsWith('Fixture.safe'))).toBe(false);
  }, 60000);
  it('rejects invalid compact transport rather than inventing instruction identities', () => {
    expect(() =>
      decodeWire({
        schemaVersion: 'aegis-wire/1',
        methods: [
          { id: 'x', nodes: [{ index: 0, inputs: [[9]] }], parameters: [], entry: 0, edges: [] },
        ],
      }),
    ).toThrow('invalid_wire_reference');
    expect(() =>
      decodeWire({
        schemaVersion: 'aegis-wire/1',
        methods: [
          {
            id: 'x',
            nodes: [{ index: 0, id: 'forged', inputs: [] }],
            parameters: [],
            entry: 0,
            edges: [],
          },
        ],
      }),
    ).toThrow('invalid_wire_node');
  });
  it('retains external request object fields as a trust boundary', async () => {
    const program = await importArtifact(
      fixtureZip([
        {
          name: 'org/springframework/web/bind/annotation/GetMapping.java',
          body: 'package org.springframework.web.bind.annotation; public @interface GetMapping {}',
        },
        {
          name: 'Fixture.java',
          body: 'import java.sql.*;class Fixture {static class Request {String query;} @org.springframework.web.bind.annotation.GetMapping void run(Request r,Statement s)throws Exception{s.executeQuery(r.query);} }',
        },
      ]),
      { kind: 'source' },
    );
    const report = analyze(program);
    expect(report.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
    expect(report.unknowns.some((u) => u.startsWith('external_object_field_boundary:'))).toBe(true);
    expect(() => validateEvidence(report, program)).not.toThrow();
  });
});
