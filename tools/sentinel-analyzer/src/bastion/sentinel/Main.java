package bastion.sentinel;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.*;
import javax.tools.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;
import org.objectweb.asm.util.Printer;

/** Read-only analysis: never defines, loads, initializes or executes uploaded classes. */
public final class Main {
  static final List<Object> findings=new ArrayList<>(), methods=new ArrayList<>(), limitations=new ArrayList<>(), classIndex=new ArrayList<>();
  static int classes=0, sources=0, failures=0, methodCount=0, instructionCount=0;
  static String file, cls, method, descriptor;
  static int line=0, instruction=-1;
  static final Set<String> WEAK=Set.of("MD2","MD4","MD5","SHA","SHA1","SHA-1","DES","DESEDE","RC2","RC4","ARCFOUR");
  static Map<String,Object> obj(Object... fields) { Map<String,Object> out=new LinkedHashMap<>(); for(int i=0;i<fields.length;i+=2)out.put((String)fields[i],fields[i+1]); return out; }
  static String safe(String value) { return value.replaceAll("(?i)(password|secret|token|api[_-]?key)\\s*[=:]\\s*[^\\s,;]+", "$1=[REDACTED]").replaceAll("(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})","[REDACTED]"); }
  static boolean secret(String value) { return value.matches("(?s).*(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----).*" ); }
  static void finding(String rule,String cwe,String title,String severity,Set<String> taint,String summary,String remediation,String source) {
    if(findings.size()>=4000){if(!limitations.contains("Finding limit reached; analysis output is partial."))limitations.add("Finding limit reached; analysis output is partial.");return;}
    String id=Integer.toHexString(Objects.hash(file,cls,method,descriptor,instruction,line,rule));
    Map<String,Object> evidence=obj("id",id+"-e","file",file,"summary",safe(summary),"sources",taint.stream().limit(30).toList());
    if(cls!=null)evidence.put("className",cls); if(method!=null)evidence.put("method",method); if(descriptor!=null)evidence.put("descriptor",descriptor);
    if(line>0)evidence.put("line",line); if(instruction>=0)evidence.put("instruction",instruction);
    findings.add(obj("id",id,"rule",rule,"cwe",cwe,"title",title,"severity",severity,"confidence",taint.isEmpty()?"high":"medium","verification",taint.isEmpty()?"observed":"dataflow_supported","source",source,"status","open",
      "description",summary+ (taint.isEmpty()?" This is a static observation; assess its security context.":" Untrusted input reaches this operation in a conservative intraprocedural analysis. Review sanitization, authorization and exploitability preconditions."),"remediation",remediation,"evidence",List.of(evidence)));
  }
  static Set<String> union(Collection<Set<String>> values) { Set<String> out=new TreeSet<>();for(Set<String>x:values){out.addAll(x);if(out.size()>30) return new TreeSet<>(out.stream().limit(30).toList());}return out; }
  static boolean sourceApi(String owner,String name) {
    return (owner.contains("HttpServletRequest")&&Set.of("getParameter","getParameterValues","getParameterMap","getHeader","getHeaders","getQueryString","getInputStream","getReader","getCookies").contains(name))
      || (owner.contains("Scanner")&&name.startsWith("next")) || (owner.contains("BufferedReader")&&name.equals("readLine"))
      || (owner.contains("Player")&&Set.of("getName","getDisplayName").contains(name))
      || (owner.endsWith("Cookie")&&name.equals("getValue"))
      || (owner.equals("java/lang/System")&&name.equals("getenv"));
  }
  static boolean sanitizer(String owner,String name) { return (owner.equals("java/lang/Integer")&&name.equals("parseInt")) || (owner.equals("java/lang/Long")&&name.equals("parseLong")) || (owner.contains("UUID")&&name.equals("fromString")); }
  static void inspect(String owner,String name,String desc,Set<String> taint,String constant,String source,boolean hardened) {
    String normalized=owner.replace('.','/');
    if(name.equals("getInstance")&&constant!=null&&(normalized.startsWith("java/security/")||normalized.startsWith("javax/crypto/"))) {
      String algorithm=constant.toUpperCase(Locale.ROOT).split("/")[0];
      if(WEAK.contains(algorithm)||constant.toUpperCase(Locale.ROOT).contains("/ECB/")) finding("weak-crypto","CWE-327","Insecure cryptographic algorithm","medium",Set.of(),"A cryptographic API uses algorithm "+safe(constant)+".","Use a modern authenticated cipher or collision-resistant digest appropriate for the security purpose.",source);
    }
    if(taint.isEmpty())return;
    String rule=null,cwe=null,title=null,remedy=null;
    if((normalized.contains("Statement")||normalized.contains("Connection")||normalized.contains("JdbcTemplate"))&&(name.startsWith("execute")||name.equals("prepareStatement")||name.equals("prepareCall")||name.equals("query"))) {
      rule="sql-injection";cwe="CWE-89";title="Untrusted data in SQL text";remedy="Use parameterized queries and bind user-controlled values separately from SQL syntax.";
    } else if((normalized.equals("java/lang/Runtime")&&name.startsWith("exec"))||(normalized.equals("java/lang/ProcessBuilder")&&(name.equals("<init>")||name.equals("command")))) {
      rule="command-injection";cwe="CWE-78";title="Untrusted data in process invocation";remedy="Avoid shell interpretation; use fixed executable/argument boundaries and allowlist user input.";
    } else if((normalized.equals("java/io/File")&&name.equals("<init>"))||((normalized.contains("Paths")||normalized.contains("Path"))&&(name.equals("get")||name.equals("of")||name.equals("resolve")))||((normalized.contains("Files")||normalized.contains("FileInputStream")||normalized.contains("FileOutputStream"))&&(name.startsWith("read")||name.startsWith("write")||name.startsWith("new")||name.equals("<init>")))) {
      rule="path-traversal";cwe="CWE-22";title="Untrusted data in filesystem path";remedy="Resolve against a fixed allowed root, normalize and verify containment; reject symlinks and unexpected path segments.";
    } else if((normalized.contains("URL")||normalized.contains("HttpClient")||normalized.contains("URLConnection"))&&(name.equals("<init>")||name.equals("openConnection")||name.equals("openStream")||name.equals("send"))) {
      rule="ssrf";cwe="CWE-918";title="Untrusted data in network destination";remedy="Allowlist destinations and schemes, validate resolved IPs and redirects, and restrict outbound access.";
    } else if((normalized.contains("ObjectInputStream")&&name.equals("readObject"))||(normalized.endsWith("Yaml")&&name.startsWith("load")&&!hardened)) {
      rule="unsafe-deserialization";cwe="CWE-502";title="Untrusted deserialization input";remedy="Use a safe schema-bound format and strict type allowlists; apply ObjectInputFilter or a safe YAML constructor.";
    } else if((normalized.contains("DocumentBuilder")||normalized.contains("SAXParser")||normalized.contains("XMLReader"))&&name.equals("parse")&&!hardened) {
      rule="xxe";cwe="CWE-611";title="Untrusted XML without observed hardening";remedy="Disable DTDs and external entities and restrict external resource access before parsing.";
    } else if((normalized.contains("ClassLoader")&&(name.equals("defineClass")||name.equals("loadClass")))||(normalized.equals("java/lang/Class")&&name.equals("forName"))) {
      rule="dynamic-loading";cwe="CWE-470";title="Untrusted class selection or loading";remedy="Use an explicit registry of allowed classes and avoid loading executable code from untrusted input.";
    } else if((normalized.contains("Command")||normalized.startsWith("org/bukkit/"))&&name.equals("dispatchCommand")) {
      rule="minecraft-command-input";cwe="CWE-78";title="Player-controlled server command";remedy="Enforce permissions in the handler and allowlist command names and arguments before dispatch.";
    }
    if(rule!=null)finding(rule,cwe,title,"high",taint,"Input reaches "+normalized.replace('/','.')+"."+name+desc+".",remedy,source);
  }

  static final class Flow extends BasicValue {
    final Set<String> taint; final String constant;
    Flow(Type type,Set<String> taint,String constant){super(type);this.taint=taint;this.constant=constant;}
    @Override public boolean equals(Object value){return value instanceof Flow x&&super.equals(value)&&taint.equals(x.taint)&&Objects.equals(constant,x.constant);}
    @Override public int hashCode(){return Objects.hash(super.hashCode(),taint,constant);}
  }
  static Set<String> taint(BasicValue value){return value instanceof Flow x?x.taint:Set.of();}
  static String constant(BasicValue value){return value instanceof Flow x?x.constant:null;}
  static BasicValue wrap(BasicValue value,Set<String> taint,String constant){return value==null?null:new Flow(value.getType(),taint,constant);}
  static final class FlowInterpreter extends BasicInterpreter {
    final boolean command, endpoint;
    FlowInterpreter(MethodNode method){super(Opcodes.ASM9); command=method.name.equals("onCommand");endpoint=annotations(method.visibleAnnotations)||annotations(method.invisibleAnnotations);}
    static boolean annotations(List<AnnotationNode> values){return values!=null&&values.stream().anyMatch(x->x.desc.contains("Mapping")||x.desc.contains("javax/ws/rs")||x.desc.contains("jakarta/ws/rs"));}
    @Override public BasicValue newParameterValue(boolean instance,int local,Type type) {
      Set<String> sources=(command&&type.getDescriptor().equals("[Ljava/lang/String;"))||(endpoint&&(type.getSort()==Type.OBJECT||type.getSort()==Type.ARRAY))?Set.of("entrypoint parameter local "+local):Set.of();
      return wrap(super.newValue(type),sources,null);
    }
    @Override public BasicValue newOperation(AbstractInsnNode insn)throws AnalyzerException {
      Object c=insn instanceof LdcInsnNode n?n.cst:null;return wrap(super.newOperation(insn),Set.of(),c instanceof String s?s:null);
    }
    @Override public BasicValue copyOperation(AbstractInsnNode insn,BasicValue value){return value;}
    @Override public BasicValue unaryOperation(AbstractInsnNode insn,BasicValue value)throws AnalyzerException{return wrap(super.unaryOperation(insn,value),taint(value),constant(value));}
    @Override public BasicValue binaryOperation(AbstractInsnNode insn,BasicValue a,BasicValue b)throws AnalyzerException{return wrap(super.binaryOperation(insn,a,b),union(List.of(taint(a),taint(b))),null);}
    @Override public BasicValue ternaryOperation(AbstractInsnNode insn,BasicValue a,BasicValue b,BasicValue c)throws AnalyzerException{return wrap(super.ternaryOperation(insn,a,b,c),union(List.of(taint(a),taint(b),taint(c))),null);}
    @Override public BasicValue naryOperation(AbstractInsnNode insn,List<? extends BasicValue> values)throws AnalyzerException {
      Set<String> sources=union(values.stream().map(Main::taint).toList());
      if(insn instanceof MethodInsnNode call){if(sourceApi(call.owner,call.name))sources=Set.of(call.owner.replace('/','.')+"."+call.name);if(sanitizer(call.owner,call.name))sources=Set.of();}
      return wrap(super.naryOperation(insn,values),sources,null);
    }
    @Override public BasicValue merge(BasicValue a,BasicValue b){BasicValue merged=super.merge(a,b);return wrap(merged,union(List.of(taint(a),taint(b))),Objects.equals(constant(a),constant(b))?constant(a):null);}
  }

  static void bytecode(Path path) throws Exception {
    byte[] bytes=Files.readAllBytes(path);if(bytes.length<8||((bytes[6]&255)*256+(bytes[7]&255))>70||((bytes[6]&255)*256+(bytes[7]&255))<45)throw new IOException("Unsupported bytecode version");
    ClassNode node=new ClassNode();new ClassReader(bytes).accept(node,ClassReader.SKIP_FRAMES);
    classes++;cls=node.name.replace('/','.');
    for(FieldNode field:node.fields){if(field.value instanceof String value&&(secret(value)||(field.name.matches("(?i).*(password|secret|api[_-]?key|access[_-]?token).*" )&&value.length()>=8&&!value.matches("(?i).*(example|change.?me|placeholder|your.?key).*")))){method=null;descriptor=null;line=0;instruction=-1;finding("hardcoded-secret","CWE-798","Hardcoded credential candidate","high",Set.of(),"A credential-like constant field embeds a non-placeholder literal. Value withheld.","Remove and rotate the credential; retrieve secrets from a controlled secret manager.","bytecode");}}
    if(classIndex.size()<10000)classIndex.add(obj("name",cls,"file",file,"superName",node.superName==null?null:node.superName.replace('/','.'),"interfaces",node.interfaces.stream().map(s->s.replace('/','.')).toList(),"fields",node.fields.stream().limit(10000).map(f->obj("name",f.name,"descriptor",f.desc)).toList()));
    for(MethodNode m:node.methods) {
      if(methods.size()>=10000){if(!limitations.contains("Method analysis limit reached."))limitations.add("Method analysis limit reached.");break;}methodCount++;
      method=m.name;descriptor=m.desc;line=0;instruction=-1;
      List<Integer> ops=new ArrayList<>();for(AbstractInsnNode in:m.instructions)if(in.getOpcode()>=0)ops.add(in.getOpcode());
      if(node.interfaces.contains("javax/net/ssl/HostnameVerifier")&&m.name.equals("verify")&&ops.equals(List.of(Opcodes.ICONST_1,Opcodes.IRETURN)))finding("tls-identity-bypass","CWE-295","TLS hostname verifier accepts every peer","high",Set.of(),"A HostnameVerifier.verify implementation unconditionally returns true.","Use the platform hostname verifier and validate the expected peer identity.","bytecode");
      if(node.interfaces.contains("javax/net/ssl/X509TrustManager")&&m.name.equals("checkServerTrusted")&&ops.equals(List.of(Opcodes.RETURN)))finding("tls-trust-bypass","CWE-295","TLS certificate trust checks are empty","high",Set.of(),"An X509TrustManager.checkServerTrusted implementation performs no checks.","Use a standard trust manager with a maintained trust store; never accept arbitrary peer certificates.","bytecode");
      List<Object> instructions=new ArrayList<>();List<String> calls=new ArrayList<>();
      Frame<BasicValue>[] frames=null;
      try{frames=new Analyzer<BasicValue>(new FlowInterpreter(m)).analyze(node.name,m);}catch(Exception error){limitations.add("Dataflow unavailable: "+cls+"."+m.name+m.desc);}
      boolean hardened=false, permission=false, privileged=false;
      // Bytecode hardening must not be inferred from a string constant alone.
      // Unresolved receiver configuration remains a review candidate.
      for(AbstractInsnNode in:m.instructions){if(in instanceof MethodInsnNode c){permission|=Set.of("hasPermission","isOp","testPermission").contains(c.name);privileged|=Set.of("setOp","shutdown","banPlayer","dispatchCommand").contains(c.name);}}
      for(int i=0;i<m.instructions.size();i++){
        AbstractInsnNode in=m.instructions.get(i);instruction=i;
        if(in instanceof LineNumberNode l){line=l.line;continue;}
        if(in.getOpcode()<0)continue;
        String detail="";
        if(in instanceof MethodInsnNode call){
          detail=call.owner.replace('/','.')+"."+call.name+call.desc;
          if(calls.size()<500)calls.add(detail);
          Set<String> sources=Set.of();String value=null;
          if(frames!=null&&frames[i]!=null){Frame<BasicValue> frame=frames[i];int args=Type.getArgumentTypes(call.desc).length;int count=args+(call.getOpcode()==Opcodes.INVOKESTATIC?0:1);List<Set<String>> ts=new ArrayList<>();for(int j=Math.max(0,frame.getStackSize()-count);j<frame.getStackSize();j++)ts.add(taint(frame.getStack(j)));sources=union(ts);if(args>0&&frame.getStackSize()>=args)value=constant(frame.getStack(frame.getStackSize()-args));}
          inspect(call.owner,call.name,call.desc,sources,value,"bytecode",hardened);
          if(call.name.equals("createTempFile")&&call.owner.equals("java/io/File"))finding("unsafe-temp-file","CWE-377","Legacy temporary-file creation","low",Set.of(),"java.io.File.createTempFile is used; verify permissions and subsequent access.","Prefer Files.createTempFile with restrictive attributes and safe deletion.","bytecode");
        } else if(in instanceof FieldInsnNode field){detail=field.owner.replace('/','.')+"."+field.name+":"+field.desc;}
        else if(in instanceof LdcInsnNode literal){detail=literal.cst instanceof String?"String constant (content withheld)":String.valueOf(literal.cst);if(literal.cst instanceof String value&&secret(value))finding("hardcoded-secret","CWE-798","Embedded credential pattern","high",Set.of(),"A string constant matches a known credential or private-key pattern. Value withheld.","Remove and rotate the credential; retrieve it from a server-side secret manager.","bytecode");}
        else if(in instanceof VarInsnNode v)detail="local "+v.var;
        if(instructions.size()<2000&&instructionCount<100000){instructions.add(obj("index",i,"opcode",Printer.OPCODES[in.getOpcode()],"detail",safe(detail)));instructionCount++;}
      }
      if(m.name.equals("onCommand")&&privileged&&!permission){instruction=0;finding("minecraft-command-authorization","CWE-862","Privileged command without observed permission check","medium",Set.of("command handler"),"onCommand invokes a privileged operation without a local permission check. Delegated authorization requires manual review.","Enforce the command permission before privileged operations and test unauthorized callers.","minecraft");}
      boolean entry=m.name.equals("main")||m.name.equals("onCommand")||m.name.equals("onEnable")||FlowInterpreter.annotations(m.visibleAnnotations)||FlowInterpreter.annotations(m.invisibleAnnotations);
      List<Object> flow=new ArrayList<>(),handlers=new ArrayList<>();
      for(int i=0;i<m.instructions.size()&&flow.size()<9000;i++){
        AbstractInsnNode in=m.instructions.get(i);int op=in.getOpcode();if(op<0)continue;
        if(in instanceof JumpInsnNode jump)flow.add(obj("from",i,"to",m.instructions.indexOf(jump.label),"kind","branch"));
        if(in instanceof TableSwitchInsnNode sw){flow.add(obj("from",i,"to",m.instructions.indexOf(sw.dflt),"kind","branch"));for(LabelNode label:sw.labels.stream().limit(1000).toList())flow.add(obj("from",i,"to",m.instructions.indexOf(label),"kind","branch"));}
        if(in instanceof LookupSwitchInsnNode sw){flow.add(obj("from",i,"to",m.instructions.indexOf(sw.dflt),"kind","branch"));for(LabelNode label:sw.labels.stream().limit(1000).toList())flow.add(obj("from",i,"to",m.instructions.indexOf(label),"kind","branch"));}
        if(op!=Opcodes.GOTO&&op!=Opcodes.ATHROW&&op!=Opcodes.TABLESWITCH&&op!=Opcodes.LOOKUPSWITCH&&!(op>=Opcodes.IRETURN&&op<=Opcodes.RETURN)&&i+1<m.instructions.size())flow.add(obj("from",i,"to",i+1,"kind","fallthrough"));
      }
      for(TryCatchBlockNode handler:m.tryCatchBlocks.stream().limit(1000).toList())handlers.add(obj("start",m.instructions.indexOf(handler.start),"end",m.instructions.indexOf(handler.end),"handler",m.instructions.indexOf(handler.handler),"type",handler.type));
      methods.add(obj("className",cls,"name",m.name,"descriptor",m.desc,"file",file,"instructions",instructions,"calls",calls,"entrypoint",entry,"reachable",false,"controlFlow",flow.stream().limit(10000).toList(),"handlers",handlers));
    }
  }

  static final class SourceScanner extends TreePathScanner<Void,Void> {
    final CompilationUnitTree unit;final Trees trees;final Map<String,String> imports=new HashMap<>(),types=new HashMap<>(),constants=new HashMap<>();
    final Map<String,Set<String>> variables=new HashMap<>();
    final Set<String> safeParsers=new HashSet<>();
    List<String> calls;boolean hardened=false,permission=false,privileged=false;String packageName;Set<String> interfaces=Set.of();
    SourceScanner(CompilationUnitTree unit,Trees trees){this.unit=unit;this.trees=trees;packageName=unit.getPackageName()==null?"":unit.getPackageName().toString();for(ImportTree item:unit.getImports()){String name=item.getQualifiedIdentifier().toString();imports.put(name.substring(name.lastIndexOf('.')+1),name.replace('.','/'));}}
    void position(Tree tree){long at=trees.getSourcePositions().getStartPosition(unit,tree);line=at<0?1:(int)unit.getLineMap().getLineNumber(at);instruction=-1;}
    String type(String value){String raw=value.replaceAll("<.*>","").replace("[]","");return imports.getOrDefault(raw,switch(raw){case "Runtime","ProcessBuilder","Integer","Long","Class","String"->"java/lang/"+raw;case "MessageDigest","SecureRandom"->"java/security/"+raw;case "Cipher","SecretKeyFactory","Mac"->"javax/crypto/"+raw;case "Statement","PreparedStatement","Connection"->"java/sql/"+raw;case "Files","Paths","Path"->"java/nio/file/"+raw;case "File","FileInputStream","FileOutputStream","ObjectInputStream","BufferedReader"->"java/io/"+raw;case "URL","URLConnection"->"java/net/"+raw;default->raw.replace('.','/');});}
    String expressionType(ExpressionTree expression){
      if(expression instanceof NewClassTree n)return type(n.getIdentifier().toString());
      if(expression instanceof MethodInvocationTree invoke){String name=name(invoke.getMethodSelect());if(name.equals("getRuntime"))return "java/lang/Runtime";if(name.equals("newDocumentBuilder"))return "javax/xml/parsers/DocumentBuilder";if(name.equals("prepareStatement"))return "java/sql/PreparedStatement";return owner(invoke.getMethodSelect());}
      String receiver=expression.toString();return type(types.getOrDefault(receiver,receiver));
    }
    String owner(ExpressionTree expression){if(expression instanceof MemberSelectTree member)return expressionType(member.getExpression());return cls==null?"":cls.replace('.','/');}
    String name(ExpressionTree expression){return expression instanceof MemberSelectTree member?member.getIdentifier().toString():expression.toString();}
    String literal(Tree expression){if(expression instanceof LiteralTree l&&l.getValue() instanceof String s)return s;return constants.get(expression.toString());}
    boolean safeParser(ExpressionTree expression){
      if(safeParsers.contains(expression.toString()))return true;
      if(expression instanceof NewClassTree node&&node.getIdentifier().toString().endsWith("Yaml"))return node.getArguments().stream().anyMatch(arg->arg instanceof NewClassTree ctor&&ctor.getIdentifier().toString().endsWith("SafeConstructor"));
      if(expression instanceof MethodInvocationTree invoke&&name(invoke.getMethodSelect()).equals("newDocumentBuilder")&&invoke.getMethodSelect() instanceof MemberSelectTree member)return safeParser(member.getExpression());
      return false;
    }
    Set<String> eval(Tree expression){
      if(expression==null)return Set.of();
      if(expression instanceof IdentifierTree id)return variables.getOrDefault(id.getName().toString(),Set.of());
      if(expression instanceof MethodInvocationTree invoke){String own=owner(invoke.getMethodSelect()),name=name(invoke.getMethodSelect());if(sourceApi(own,name))return Set.of(own.replace('/','.')+"."+name);if(sanitizer(own,name))return Set.of();List<Set<String>> ts=invoke.getArguments().stream().map(this::eval).collect(Collectors.toCollection(ArrayList::new));if(invoke.getMethodSelect() instanceof MemberSelectTree member)ts.add(eval(member.getExpression()));return union(ts);}
      Set<String> evaluated=expression.accept(new TreeScanner<Set<String>,Void>(){
        @Override public Set<String> reduce(Set<String>a,Set<String>b){return union(List.of(a==null?Set.of():a,b==null?Set.of():b));}
        @Override public Set<String> visitIdentifier(IdentifierTree id,Void unused){return variables.getOrDefault(id.getName().toString(),Set.of());}
        @Override public Set<String> visitMethodInvocation(MethodInvocationTree invoke,Void unused){return eval(invoke);}
      },null);
      return evaluated==null?Set.of():evaluated;
    }
    @Override public Void visitClass(ClassTree node,Void unused){String before=cls;Set<String> beforeInterfaces=interfaces;interfaces=node.getImplementsClause().stream().map(Object::toString).collect(Collectors.toSet());cls=(packageName.isEmpty()?"":packageName+".")+node.getSimpleName();classes++;if(classIndex.size()<10000)classIndex.add(obj("name",cls,"file",file,"superName",node.getExtendsClause()==null?null:node.getExtendsClause().toString(),"interfaces",node.getImplementsClause().stream().map(Object::toString).toList(),"fields",node.getMembers().stream().filter(m->m instanceof VariableTree).map(m->{VariableTree field=(VariableTree)m;return obj("name",field.getName().toString(),"descriptor",field.getType().toString());}).limit(10000).toList()));super.visitClass(node,unused);cls=before;interfaces=beforeInterfaces;return null;}
    @Override public Void visitMethod(MethodTree node,Void unused){
      String beforeMethod=method,beforeDesc=descriptor;method=node.getName().toString();descriptor="("+node.getParameters().stream().map(p->p.getType().toString()).collect(Collectors.joining(","))+")";methodCount++;
      if(node.getBody()!=null&&interfaces.stream().anyMatch(i->i.endsWith("HostnameVerifier"))&&method.equals("verify")&&node.getBody().getStatements().size()==1&&node.getBody().getStatements().get(0) instanceof ReturnTree ret&&ret.getExpression() instanceof LiteralTree literal&&Boolean.TRUE.equals(literal.getValue())){position(node);finding("tls-identity-bypass","CWE-295","TLS hostname verifier accepts every peer","high",Set.of(),"A HostnameVerifier.verify implementation unconditionally returns true.","Use the platform hostname verifier and validate the expected peer identity.","source");}
      if(node.getBody()!=null&&interfaces.stream().anyMatch(i->i.endsWith("X509TrustManager"))&&method.equals("checkServerTrusted")&&node.getBody().getStatements().isEmpty()){position(node);finding("tls-trust-bypass","CWE-295","TLS certificate trust checks are empty","high",Set.of(),"An X509TrustManager.checkServerTrusted implementation performs no checks.","Use a standard trust manager and maintained trust store.","source");}
      Map<String,Set<String>> oldVars=new HashMap<>(variables);Map<String,String> oldTypes=new HashMap<>(types);Map<String,String> oldConstants=new HashMap<>(constants);
      calls=new ArrayList<>();safeParsers.clear();hardened=false;permission=false;privileged=false;
      for(VariableTree p:node.getParameters()){types.put(p.getName().toString(),p.getType().toString());if((method.equals("onCommand")&&p.getType().toString().equals("String[]"))||p.getModifiers().getAnnotations().stream().anyMatch(a->a.toString().matches("(?s).*(RequestParam|PathVariable|RequestBody|QueryParam|FormParam).*")))variables.put(p.getName().toString(),Set.of("entrypoint parameter "+p.getName()));}
      super.visitMethod(node,unused);
      if(method.equals("onCommand")&&privileged&&!permission){position(node);finding("minecraft-command-authorization","CWE-862","Privileged command without observed permission check","medium",Set.of("command handler"),"onCommand invokes a privileged operation without a local permission check. Delegated authorization requires manual review.","Check permissions before privileged operations.","minecraft");}
      if(methods.size()<10000)methods.add(obj("className",cls,"name",method,"descriptor",descriptor,"file",file,"instructions",List.of(),"calls",calls.stream().limit(500).toList(),"entrypoint",method.equals("main")||method.equals("onCommand")||node.getModifiers().getAnnotations().stream().anyMatch(a->a.toString().contains("Mapping")),"reachable",false));
      variables.clear();variables.putAll(oldVars);types.clear();types.putAll(oldTypes);constants.clear();constants.putAll(oldConstants);method=beforeMethod;descriptor=beforeDesc;return null;
    }
    @Override public Void visitVariable(VariableTree node,Void unused){
      String name=node.getName().toString();if(node.getType()!=null)types.put(name,node.getType().toString());
      if(node.getInitializer()!=null&&safeParser(node.getInitializer()))safeParsers.add(name);
      if(node.getInitializer()!=null){variables.put(name,eval(node.getInitializer()));String value=literal(node.getInitializer());if(value!=null){constants.put(name,value);if(secret(value)||(name.matches("(?i).*(password|secret|apiKey|accessToken).*" )&&value.length()>=8&&!value.matches("(?i).*(example|change.?me|placeholder|your.?key).*"))){position(node);finding("hardcoded-secret","CWE-798","Hardcoded credential candidate","high",Set.of(),"A credential-like variable has a non-placeholder literal value. Value withheld.","Remove and rotate the credential; use a secret manager.","source");}}}
      return super.visitVariable(node,unused);
    }
    @Override public Void visitAssignment(AssignmentTree node,Void unused){String name=node.getVariable().toString();variables.put(name,eval(node.getExpression()));String value=literal(node.getExpression());if(value==null)constants.remove(name);else constants.put(name,value);return super.visitAssignment(node,unused);}
    @Override public Void visitIf(IfTree node,Void unused){
      scan(node.getCondition(),unused);Map<String,Set<String>> before=new HashMap<>(variables);Map<String,String> beforeConstants=new HashMap<>(constants);
      scan(node.getThenStatement(),unused);Map<String,Set<String>> left=new HashMap<>(variables);Map<String,String> leftConstants=new HashMap<>(constants);
      variables.clear();variables.putAll(before);constants.clear();constants.putAll(beforeConstants);scan(node.getElseStatement(),unused);
      Set<String> keys=new HashSet<>(variables.keySet());keys.addAll(left.keySet());for(String key:keys)variables.put(key,union(List.of(left.getOrDefault(key,Set.of()),variables.getOrDefault(key,Set.of()))));
      constants.entrySet().removeIf(e->!Objects.equals(leftConstants.get(e.getKey()),e.getValue()));return null;
    }
    @Override public Void visitEnhancedForLoop(EnhancedForLoopTree node,Void unused){variables.put(node.getVariable().getName().toString(),eval(node.getExpression()));types.put(node.getVariable().getName().toString(),node.getVariable().getType().toString());return super.visitEnhancedForLoop(node,unused);}
    @Override public Void visitMethodInvocation(MethodInvocationTree node,Void unused){
      position(node);String own=owner(node.getMethodSelect()),name=name(node.getMethodSelect());Set<String> ts=union(node.getArguments().stream().map(this::eval).toList());
      if(node.getMethodSelect() instanceof MemberSelectTree member)ts=union(List.of(ts,eval(member.getExpression())));
      String value=node.getArguments().isEmpty()?null:literal(node.getArguments().get(0));
      if(node.getMethodSelect() instanceof MemberSelectTree member&&Set.of("add","put","append").contains(name)){String receiver=member.getExpression().toString();if(variables.containsKey(receiver))variables.put(receiver,union(List.of(variables.get(receiver),ts)));}
      if(name.equals("setFeature")&&node.getArguments().size()>=2&&"http://apache.org/xml/features/disallow-doctype-decl".equals(value)&&node.getArguments().get(1) instanceof LiteralTree literal&&Boolean.TRUE.equals(literal.getValue())&&node.getMethodSelect() instanceof MemberSelectTree member)safeParsers.add(member.getExpression().toString());
      boolean configured=node.getMethodSelect() instanceof MemberSelectTree member&&safeParser(member.getExpression());
      inspect(own,name,"",ts,value,"source",configured);
      if(own.equals("java/io/File")&&name.equals("createTempFile"))finding("unsafe-temp-file","CWE-377","Legacy temporary-file creation","low",Set.of(),"java.io.File.createTempFile is used; verify permissions and subsequent access.","Prefer Files.createTempFile with restrictive attributes and safe deletion.","source");
      if(calls!=null&&calls.size()<500)calls.add(own.replace('/','.')+"."+name);
      permission|=Set.of("hasPermission","isOp","testPermission").contains(name);privileged|=Set.of("setOp","shutdown","banPlayer","dispatchCommand").contains(name);
      return super.visitMethodInvocation(node,unused);
    }
    @Override public Void visitNewClass(NewClassTree node,Void unused){position(node);inspect(type(node.getIdentifier().toString()),"<init>","",union(node.getArguments().stream().map(this::eval).toList()),null,"source",hardened);return super.visitNewClass(node,unused);}
  }
  static void source(Path path)throws Exception {
    JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();if(compiler==null)throw new IOException("JDK compiler unavailable");
    DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
    try(StandardJavaFileManager manager=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)){
      JavacTask task=(JavacTask)compiler.getTask(new StringWriter(),manager,diagnostics,List.of("-proc:none","-implicit:none","-encoding","UTF-8"),null,manager.getJavaFileObjects(path.toFile()));
      Trees trees=Trees.instance(task);for(CompilationUnitTree unit:task.parse())new SourceScanner(unit,trees).scan(unit,null);
      if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)){failures++;limitations.add("Source parse errors: "+file);}
      sources++;
    }
  }
  public static void main(String[] args)throws Exception {
    if(args.length!=1)throw new IllegalArgumentException("Expected trusted manifest path");
    for(String item:Files.readAllLines(Path.of(args[0]),StandardCharsets.UTF_8)){
      String[] fields=item.split("\t");if(fields.length!=3)throw new IOException("Invalid manifest");
      file=new String(Base64.getDecoder().decode(fields[1]),StandardCharsets.UTF_8);Path path=Path.of(new String(Base64.getDecoder().decode(fields[2]),StandardCharsets.UTF_8));
      cls=null;method=null;descriptor=null;line=0;instruction=-1;
      try{if(fields[0].equals("class"))bytecode(path);else source(path);}catch(Exception error){failures++;limitations.add("Unsupported or malformed "+fields[0]+": "+file);}
    }
    System.out.print(json(obj("findings",findings,"methods",methods,"classIndex",classIndex,"classes",classes,"sourceFiles",sources,"methodCount",methodCount,"failedFiles",failures,"limitations",limitations.stream().limit(200).toList())));
  }
  static String json(Object value){
    if(value==null)return "null";if(value instanceof Boolean||value instanceof Number)return value.toString();
    if(value instanceof Map<?,?> map)return "{"+map.entrySet().stream().map(e->json(e.getKey().toString())+":"+json(e.getValue())).collect(Collectors.joining(","))+"}";
    if(value instanceof Collection<?> list)return "["+list.stream().map(Main::json).collect(Collectors.joining(","))+"]";
    StringBuilder out=new StringBuilder("\"");for(char c:value.toString().toCharArray()){if(c=='"'||c=='\\')out.append('\\').append(c);else if(c<32)out.append(String.format("\\u%04x",(int)c));else out.append(c);}return out.append('"').toString();
  }
}
