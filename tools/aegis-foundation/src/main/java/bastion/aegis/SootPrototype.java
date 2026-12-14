package bastion.aegis;

import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

/** Import all concrete bodies on the same class directory used by the ASM producer. */
public final class SootPrototype {
  public static void main(String[] args) {
    long start=System.nanoTime();
    var view=new JavaView(new JavaClassPathAnalysisInputLocation(args[0]));
    int[] counts=new int[5];
    view.getClasses().forEach(c->{
      counts[0]++;
      c.getMethods().forEach(m->{
        counts[1]++;
        if(m.isConcrete()){
          try { var body=m.getBody(); counts[2]+=body.getStmts().size();body.getStmtGraph().validateStmtConnectionsInGraph();for(var stmt:body.getStmts())counts[4]+=body.getStmtGraph().exceptionalSuccessors(stmt).size(); }
          catch(Exception ex){ counts[3]++; }
        }
      });
    });
    long memory=Runtime.getRuntime().totalMemory()-Runtime.getRuntime().freeMemory();
    System.out.printf("{\"producer\":\"SootUp-2.0.0\",\"classes\":%d,\"methods\":%d,\"statements\":%d,\"bodyFailures\":%d,\"exceptionalEdges\":%d,\"importMs\":%.3f,\"usedHeapBytes\":%d}%n",counts[0],counts[1],counts[2],counts[3],counts[4],(System.nanoTime()-start)/1e6,memory);
  }
}
