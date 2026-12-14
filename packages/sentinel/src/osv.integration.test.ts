import { it,expect } from 'vitest';
import { identifyDependencies,lookupDependencies } from './index.js';
it.skipIf(process.env.SENTINEL_OSV_TEST!=='true')('real OSV metadata lookup identifies advisories without claiming application reachability',async()=>{
  const dependencies=identifyDependencies([{path:'META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties',bytes:Buffer.from('groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1')}]);
  const findings=await lookupDependencies(dependencies,{enabled:true});expect(dependencies[0]?.lookupStatus).toBe('complete');expect(findings.length).toBeGreaterThan(0);expect(findings.every(f=>f.verification==='review_required')).toBe(true);expect(dependencies[0]?.reachable).toBe('unknown');
},30000);
