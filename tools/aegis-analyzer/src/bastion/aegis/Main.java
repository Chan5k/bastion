package bastion.aegis;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;
import org.objectweb.asm.util.Printer;

/** Read-only producer. Never loads target classes or invokes customer build scripts. */
public final class Main {
  static Map<String,Object> obj(Object... fields) {
    Map<String,Object> out=new LinkedHashMap<>();
    for(int i=0;i<fields.length;i+=2) out.put((String)fields[i],fields[i+1]);
    return out;
  }
  static String sig(String owner,String name,String desc) { return owner+"."+name+desc; }
  static Map<String,Object> signature(String owner,String name,String desc) {return obj("owner",owner,"name",name,"descriptor",desc);}

  static final class Defs extends SourceInterpreter {
    final Map<AbstractInsnNode,List<Set<AbstractInsnNode>>> inputs=new IdentityHashMap<>();
    final Map<Integer,AbstractInsnNode> parameters=new TreeMap<>();
    Defs(){super(Opcodes.ASM9);}
    void record(AbstractInsnNode insn,List<? extends SourceValue> values){
      List<Set<AbstractInsnNode>> slots=inputs.computeIfAbsent(insn,k->new ArrayList<>());
      while(slots.size()<values.size()) slots.add(Collections.newSetFromMap(new IdentityHashMap<>()));
      for(int i=0;i<values.size();i++) slots.get(i).addAll(values.get(i).insns);
    }
    @Override public SourceValue newParameterValue(boolean instance,int local,Type type){
      AbstractInsnNode node=parameters.computeIfAbsent(local,k->new LabelNode());
      return new SourceValue(type.getSize(),node);
    }
    @Override public SourceValue copyOperation(AbstractInsnNode i,SourceValue v){record(i,List.of(v));return super.copyOperation(i,v);}
    @Override public SourceValue unaryOperation(AbstractInsnNode i,SourceValue v){record(i,List.of(v));return super.unaryOperation(i,v);}
    @Override public SourceValue binaryOperation(AbstractInsnNode i,SourceValue a,SourceValue b){record(i,List.of(a,b));return super.binaryOperation(i,a,b);}
    @Override public SourceValue ternaryOperation(AbstractInsnNode i,SourceValue a,SourceValue b,SourceValue c){record(i,List.of(a,b,c));return super.ternaryOperation(i,a,b,c);}
    @Override public SourceValue naryOperation(AbstractInsnNode i,List<? extends SourceValue> v){record(i,v);return super.naryOperation(i,v);}
    @Override public void returnOperation(AbstractInsnNode i,SourceValue v,SourceValue expected){record(i,List.of(v));}
  }

  static final class Types extends BasicInterpreter {
    final Map<AbstractInsnNode,String> outputs=new IdentityHashMap<>();
    Types(){super(Opcodes.ASM9);}
    BasicValue track(AbstractInsnNode n,BasicValue value){outputs.put(n,value==null?"V":value.getType()==null?"<unknown>":value.getType().getDescriptor());return value;}
    @Override public BasicValue newOperation(AbstractInsnNode n)throws AnalyzerException{return track(n,super.newOperation(n));}
    @Override public BasicValue copyOperation(AbstractInsnNode n,BasicValue v)throws AnalyzerException{return track(n,super.copyOperation(n,v));}
    @Override public BasicValue unaryOperation(AbstractInsnNode n,BasicValue v)throws AnalyzerException{return track(n,super.unaryOperation(n,v));}
    @Override public BasicValue binaryOperation(AbstractInsnNode n,BasicValue a,BasicValue b)throws AnalyzerException{return track(n,super.binaryOperation(n,a,b));}
    @Override public BasicValue ternaryOperation(AbstractInsnNode n,BasicValue a,BasicValue b,BasicValue c)throws AnalyzerException{return track(n,super.ternaryOperation(n,a,b,c));}
    @Override public BasicValue naryOperation(AbstractInsnNode n,List<? extends BasicValue> v)throws AnalyzerException{return track(n,super.naryOperation(n,v));}
  }

  static Object method(ClassNode owner,MethodNode m,String file,List<Integer> offsets){
    String id=sig(owner.name,m.name,m.desc);
    Map<AbstractInsnNode,String> ids=new IdentityHashMap<>();
    for(int i=0;i<m.instructions.size();i++) ids.put(m.instructions.get(i),id+"@"+i);
    List<Object> nodes=new ArrayList<>(), edges=new ArrayList<>();
    List<String> unknowns=new ArrayList<>(), parameters=new ArrayList<>();
    Defs defs=new Defs();
    Types types=new Types();
    Set<String> edgeKeys=new HashSet<>();
    Analyzer<SourceValue> analyzer=new Analyzer<>(defs){
      private void edge(int from,int to,String kind){
        String key=from+":"+to+":"+kind;
        if(edgeKeys.add(key)) edges.add(obj("from",id+"@"+from,"to",id+"@"+to,"kind",kind));
      }
      @Override protected void newControlFlowEdge(int from,int to){edge(from,to,"normal");}
      @Override protected boolean newControlFlowExceptionEdge(int from,int to){edge(from,to,"exception");return true;}
    };
    if(m.instructions.size()>0) try{analyzer.analyze(owner.name,m);}catch(Exception ex){unknowns.add("frame_analysis_failed:"+ex.getClass().getSimpleName());}
    if(m.instructions.size()>0) try{new Analyzer<BasicValue>(types).analyze(owner.name,m);}catch(Exception ex){unknowns.add("type_analysis_failed:"+ex.getClass().getSimpleName());}
    int local=(m.access&Opcodes.ACC_STATIC)==0?1:0, paramOrdinal=0, synthetic=-1;
    if(local==1){
      AbstractInsnNode p=defs.parameters.get(0);
      String pid=id+"@"+synthetic;
      if(p!=null) ids.put(p,pid);
      nodes.add(obj("id",pid,"index",synthetic--,"op","PARAM","type","L"+owner.name+";","offset",null,"line",null,"inputs",List.of(),"parameter",-1));
      parameters.add(pid);
    }
    for(Type type:Type.getArgumentTypes(m.desc)){
      AbstractInsnNode p=defs.parameters.get(local);
      String pid=id+"@"+synthetic;
      if(p!=null) ids.put(p,pid);
      nodes.add(obj("id",pid,"index",synthetic--,"op","PARAM","type",type.getDescriptor(),"offset",null,"line",null,"inputs",List.of(),"parameter",paramOrdinal++));
      parameters.add(pid);local+=type.getSize();
    }
    int line=0, real=0;
    for(int i=0;i<m.instructions.size();i++){
      AbstractInsnNode insn=m.instructions.get(i);int op=insn.getOpcode();
      if(insn instanceof LineNumberNode l) line=l.line;
      List<Object> inputs=new ArrayList<>();
      for(Set<AbstractInsnNode> slot:defs.inputs.getOrDefault(insn,List.of())){
        List<String> references=new ArrayList<>();
        for(AbstractInsnNode origin:slot){String ref=ids.get(origin);if(ref!=null)references.add(ref);else unknowns.add("unresolved_definition:"+i);}
        Collections.sort(references);inputs.add(references);
      }
      Integer offset=op<0?null:(real<offsets.size()?offsets.get(real):null);
      if(op>=0) real++;
      Map<String,Object> n=obj("id",ids.get(insn),"index",i,"op",op<0?"META":Printer.OPCODES[op],"type",op<0?null:types.outputs.getOrDefault(insn,"V"),"offset",offset,"line",line>0?line:null,"inputs",inputs);
      if(insn instanceof MethodInsnNode c){
        Map<String,Object> call=signature(c.owner,c.name,c.desc);
        call.put("dispatch",op==Opcodes.INVOKESTATIC?"static":op==Opcodes.INVOKESPECIAL?"special":op==Opcodes.INVOKEINTERFACE?"interface":"virtual");
        n.put("call",call);n.put("type",Type.getReturnType(c.desc).getDescriptor());
      }
      if(insn instanceof InvokeDynamicInsnNode c){
        Map<String,Object> call=signature("<dynamic>",c.name,c.desc);call.put("dispatch","dynamic");n.put("call",call);
        n.put("bootstrap",sig(c.bsm.getOwner(),c.bsm.getName(),c.bsm.getDesc()));
        n.put("type",Type.getReturnType(c.desc).getDescriptor());
        List<Object> targets=new ArrayList<>();for(Object arg:c.bsmArgs)if(arg instanceof Handle h){Map<String,Object> target=signature(h.getOwner(),h.getName(),h.getDesc());target.put("kind",h.getTag()==Opcodes.H_INVOKESTATIC?"static":h.getTag()==Opcodes.H_INVOKEINTERFACE?"interface":(h.getTag()==Opcodes.H_INVOKESPECIAL||h.getTag()==Opcodes.H_NEWINVOKESPECIAL)?"special":"virtual");targets.add(target);if(h.getTag()==Opcodes.H_NEWINVOKESPECIAL)unknowns.add("constructor_lambda_requires_heap_model:"+i);}
        n.put("lambdaTargets",targets);
        if(!Set.of("java/lang/invoke/StringConcatFactory","java/lang/invoke/LambdaMetafactory").contains(c.bsm.getOwner())) unknowns.add("invokedynamic_requires_model:"+i);
      }
      if(insn instanceof FieldInsnNode f){n.put("field",signature(f.owner,f.name,f.desc));n.put("type",f.desc);}
      if(insn instanceof TypeInsnNode t)n.put("type",op==Opcodes.INSTANCEOF?"I":t.desc.startsWith("[")?t.desc:"L"+t.desc+";");
      if(insn instanceof JumpInsnNode j)n.put("target",ids.get(j.label));
      if(insn instanceof TableSwitchInsnNode sw){List<Object> targets=new ArrayList<>();for(int k=0;k<sw.labels.size();k++)targets.add(obj("key",sw.min+k,"target",ids.get(sw.labels.get(k))));n.put("switchTargets",targets);n.put("defaultTarget",ids.get(sw.dflt));}
      if(insn instanceof LookupSwitchInsnNode sw){List<Object> targets=new ArrayList<>();for(int k=0;k<sw.labels.size();k++)targets.add(obj("key",sw.keys.get(k),"target",ids.get(sw.labels.get(k))));n.put("switchTargets",targets);n.put("defaultTarget",ids.get(sw.dflt));}
      if(insn instanceof LdcInsnNode c){
        if(c.cst instanceof String)n.put("constant",c.cst);
        else if(c.cst instanceof Number value){
          if(!Double.isFinite(value.doubleValue())||(value instanceof Long && Math.abs(value.doubleValue())>9007199254740991d))unknowns.add("numeric_constant_outside_exact_domain:"+i);
          else n.put("constant",value);
        }
      }
      if(op>=Opcodes.ICONST_M1&&op<=Opcodes.ICONST_5)n.put("constant",op-Opcodes.ICONST_0);
      if(op==Opcodes.ACONST_NULL)n.put("constant",null);
      if(insn instanceof IincInsnNode increment)n.put("increment",increment.incr);
      if(insn instanceof IntInsnNode c && op!=Opcodes.NEWARRAY)n.put("constant",c.operand);
      if(op==Opcodes.JSR||op==Opcodes.RET)unknowns.add("legacy_subroutine");
      nodes.add(n);
    }
    if(real!=offsets.size()) unknowns.add("bytecode_offset_count_mismatch");
    if((m.access&(Opcodes.ACC_NATIVE|Opcodes.ACC_ABSTRACT))!=0)unknowns.add("body_unavailable");
    List<String> annotations=new ArrayList<>();
    if(m.visibleAnnotations!=null)for(AnnotationNode a:m.visibleAnnotations)annotations.add(a.desc);
    if(m.invisibleAnnotations!=null)for(AnnotationNode a:m.invisibleAnnotations)annotations.add(a.desc);
    Map<String,Object> out=signature(owner.name,m.name,m.desc);
    String sourceFile=owner.sourceFile==null?null:(owner.name.contains("/")?owner.name.substring(0,owner.name.lastIndexOf('/')+1):"")+owner.sourceFile;
    out.putAll(obj("id",id,"file",file,"sourceFile",sourceFile,"access",m.access,"annotations",annotations,"parameters",parameters,"nodes",nodes,"edges",edges,"entry",m.instructions.size()>0?id+"@0":null,"unknowns",unknowns.stream().distinct().sorted().toList()));
    return out;
  }

  /** Decode raw Code attributes solely for original byte offsets; ASM owns instruction semantics. */
  static Map<String,List<Integer>> offsets(byte[] bytes)throws IOException{
    DataInputStream in=new DataInputStream(new ByteArrayInputStream(bytes));in.readInt();in.readInt();
    String[] cp=new String[in.readUnsignedShort()];
    for(int i=1;i<cp.length;i++)switch(in.readUnsignedByte()){
      case 1: cp[i]=in.readUTF();break;
      case 3:case 4: in.skipNBytes(4);break;
      case 5:case 6: in.skipNBytes(8);i++;break;
      case 7:case 8:case 16:case 19:case 20:in.skipNBytes(2);break;
      case 9:case 10:case 11:case 12:case 17:case 18:in.skipNBytes(4);break;
      case 15:in.skipNBytes(3);break;
      default:throw new IOException("unknown_constant_pool_tag");
    }
    in.skipNBytes(6);in.skipNBytes(2L*in.readUnsignedShort());
    int fields=in.readUnsignedShort();for(int i=0;i<fields;i++){in.skipNBytes(6);skipAttributes(in);}
    Map<String,List<Integer>> result=new HashMap<>();int methods=in.readUnsignedShort();
    for(int i=0;i<methods;i++){
      in.readUnsignedShort();String name=cp[in.readUnsignedShort()],desc=cp[in.readUnsignedShort()];int attrs=in.readUnsignedShort();
      for(int j=0;j<attrs;j++){
        String attr=cp[in.readUnsignedShort()];int len=in.readInt();if(len<0)throw new IOException("attribute_length");
        byte[] data=in.readNBytes(len);if(data.length!=len)throw new EOFException();
        if(attr.equals("Code")){
          DataInputStream codeIn=new DataInputStream(new ByteArrayInputStream(data));codeIn.skipNBytes(4);int size=codeIn.readInt();
          if(size<0||size>65535)throw new IOException("code_length");byte[] code=codeIn.readNBytes(size);if(code.length!=size)throw new EOFException();
          List<Integer> list=new ArrayList<>();for(int pos=0;pos<code.length;){list.add(pos);int op=code[pos]&255,step=1;
            if(op==170||op==171){int pad=(pos+4)&~3;DataInputStream sw=new DataInputStream(new ByteArrayInputStream(code,pad,code.length-pad));sw.readInt();
              if(op==170){int low=sw.readInt(),high=sw.readInt();long count=(long)high-low+1;if(count<0||count>16384)throw new IOException("switch_length");step=(int)(pad-pos+12+count*4);}
              else{int count=sw.readInt();if(count<0||count>8192)throw new IOException("switch_length");step=pad-pos+8+count*8;}
            }else if(op==196){if(pos+1>=code.length)throw new EOFException();step=(code[pos+1]&255)==132?6:4;}
            else if(op==185||op==186||op==200||op==201)step=5;
            else if(op==197)step=4;
            else if(op==17||op==19||op==20||op==132||(op>=153&&op<=168)||(op>=178&&op<=184)||op==187||op==189||op==192||op==193||op==198||op==199)step=3;
            else if(op==16||op==18||(op>=21&&op<=25)||(op>=54&&op<=58)||op==169||op==188)step=2;
            if(pos+step>code.length)throw new IOException("instruction_length");pos+=step;
          }result.put(name+desc,list);
        }
      }
    }return result;
  }
  static void skipAttributes(DataInputStream in)throws IOException{int n=in.readUnsignedShort();for(int i=0;i<n;i++){in.readUnsignedShort();long size=Integer.toUnsignedLong(in.readInt());in.skipNBytes(size);}}

  public static void main(String[] args)throws Exception{
    long start=System.nanoTime();
    if((args.length!=2&&args.length!=3)||!args[1].matches("[a-f0-9]{64}"))throw new IllegalArgumentException("manifest_and_hash_required");
    boolean compact=args.length==3&&args[2].equals("--compact");
    List<Object> classes=new ArrayList<>(),methods=new ArrayList<>();List<String> unknowns=new ArrayList<>();
    int count=0,total=0;
    scan: for(String line:Files.readAllLines(Path.of(args[0]))){
      if(++count>20000)throw new IOException("class_limit");String[] parts=line.split("\t");if(parts.length!=2)throw new IOException("manifest");
      String file=new String(Base64.getDecoder().decode(parts[0]),java.nio.charset.StandardCharsets.UTF_8);
      byte[] bytes=Files.readAllBytes(Path.of(new String(Base64.getDecoder().decode(parts[1]),java.nio.charset.StandardCharsets.UTF_8)));
      try{
        ClassNode c=new ClassNode();new ClassReader(bytes).accept(c,ClassReader.SKIP_FRAMES);Map<String,List<Integer>> locations=offsets(bytes);
        classes.add(obj("name",c.name,"superName",c.superName,"interfaces",c.interfaces,"access",c.access));
        for(MethodNode m:c.methods){total+=m.instructions.size();if(methods.size()>=10000||total>250000){unknowns.add("graph_budget; remaining methods were not imported");break scan;}methods.add(method(c,m,file,locations.getOrDefault(m.name+m.desc,List.of())));}
      }catch(IOException ex){throw ex;}catch(Exception ex){unknowns.add("class_parse_failed:"+file+":"+ex.getClass().getSimpleName());}
    }
    // Bound the serialized graph before writing its envelope; never emit truncated JSON.
    List<Object> emitted=new ArrayList<>();long chars=0;
    for(Object m:methods){Object export=compact?compactMethod(m):m;CountingWriter size=new CountingWriter();writeJson(export,size);if(chars+size.count>48L*1024*1024){unknowns.add("ir_output_budget; remaining methods were not exported");break;}chars+=size.count;emitted.add(export);}
    methods=emitted;
    Writer writer=new BufferedWriter(new OutputStreamWriter(System.out,java.nio.charset.StandardCharsets.UTF_8));
    writeJson(obj("schemaVersion",compact?"aegis-wire/1":"aegis-ir/1","producer","asm-def-use/2","toolchain",obj("javaVersion",System.getProperty("java.version"),"libraries",List.of()),"artifactHash",args[1],"dependencies",List.of(),"classes",classes,"methods",methods,"unknowns",unknowns),writer);writer.flush();
    System.err.println(json(obj("producer","asm-def-use/2","classes",classes.size(),"methods",methods.size(),"treeNodes",total,"importMs",(System.nanoTime()-start)/1e6,"usedHeapBytes",Runtime.getRuntime().totalMemory()-Runtime.getRuntime().freeMemory())));
  }
  static String json(Object value){
    if(value==null)return "null";
    if(value instanceof String s){StringBuilder out=new StringBuilder("\"");for(char c:s.toCharArray())switch(c){case '"':out.append("\\\"");break;case '\\':out.append("\\\\");break;default:if(c<32)out.append(String.format("\\u%04x",(int)c));else out.append(c);}return out.append('"').toString();}
    if(value instanceof Number||value instanceof Boolean)return value.toString();
    if(value instanceof Map<?,?> m){List<String> entries=new ArrayList<>();m.forEach((k,v)->entries.add(json(k.toString())+":"+json(v)));return "{"+String.join(",",entries)+"}";}
    if(value instanceof Collection<?> c)return "["+String.join(",",c.stream().map(Main::json).toList())+"]";
    throw new IllegalArgumentException("json_type");
  }
  /** Stream graph serialization to avoid retaining several complete JSON copies. */
  static void writeJson(Object value,Writer out)throws IOException{
    if(value instanceof Map<?,?> m){
      out.write('{');boolean first=true;
      for(var entry:m.entrySet()){if(!first)out.write(',');first=false;out.write(json(entry.getKey().toString()));out.write(':');writeJson(entry.getValue(),out);}out.write('}');
    }else if(value instanceof Collection<?> c){
      out.write('[');boolean first=true;for(Object entry:c){if(!first)out.write(',');first=false;writeJson(entry,out);}out.write(']');
    }else out.write(json(value));
  }
  static final class CountingWriter extends Writer {
    long count=0;
    @Override public void write(char[] value,int start,int length){count+=length;}
    @Override public void write(String value){count+=value.length();}
    @Override public void write(int value){count++;}
    @Override public void flush(){}
    @Override public void close(){}
  }
  static int index(Object id){String value=(String)id;return Integer.parseInt(value.substring(value.lastIndexOf('@')+1));}
  @SuppressWarnings("unchecked") static Object compactMethod(Object value){
    Map<String,Object> m=(Map<String,Object>)value;
    List<Object> nodes=new ArrayList<>();
    for(Object item:(List<Object>)m.get("nodes")){
      Map<String,Object> n=(Map<String,Object>)item;n.remove("id");
      List<Object> inputs=new ArrayList<>();for(Object slot:(List<Object>)n.get("inputs"))inputs.add(((List<Object>)slot).stream().map(Main::index).toList());n.put("inputs",inputs);
      if(n.containsKey("target"))n.put("target",index(n.get("target")));nodes.add(n);
      if(n.containsKey("defaultTarget"))n.put("defaultTarget",index(n.get("defaultTarget")));
      if(n.containsKey("switchTargets"))for(Object target:(List<Object>)n.get("switchTargets")){Map<String,Object> t=(Map<String,Object>)target;t.put("target",index(t.get("target")));}
    }
    m.put("nodes",nodes);m.put("parameters",((List<Object>)m.get("parameters")).stream().map(Main::index).toList());
    if(m.get("entry")!=null)m.put("entry",index(m.get("entry")));
    List<Object> edges=new ArrayList<>();for(Object edge:(List<Object>)m.get("edges")){Map<String,Object> e=(Map<String,Object>)edge;edges.add(obj("from",index(e.get("from")),"to",index(e.get("to")),"kind",e.get("kind")));}m.put("edges",edges);
    return m;
  }
}
