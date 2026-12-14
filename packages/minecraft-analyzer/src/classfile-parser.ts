/**
 * Production-grade JVM binary classfile parser.
 *
 * Fully parses Java classfiles (JVMS 4.x) including the constant pool, class
 * hierarchy, fields, methods, code attributes, instructions, and annotations.
 * Designed to support deep bytecode compatibility scanning for Polymorphic VM
 * candidate selection.
 */

export interface ParsedConstantPool {
  count: number;
  resolveUtf8: (idx: number) => string | null;
  resolveClass: (idx: number) => string | null;
  resolveString: (idx: number) => string | null;
  resolveInteger: (idx: number) => number | null;
  resolveMemberRef: (idx: number) => { owner: string; name: string; descriptor: string } | null;
  resolveNameAndType: (idx: number) => { name: string; descriptor: string } | null;
  tagAt: (idx: number) => number;
}

export interface ParsedCode {
  maxStack: number;
  maxLocals: number;
  codeLength: number;
  opcodes: number[];
  instructionCount: number;
  tryCatchBlocks: number;
  hasBackwardBranch: boolean;
  unsupportedOpcodes: number[];
}

export interface ParsedMethod {
  name: string;
  descriptor: string;
  accessFlags: number;
  isStatic: boolean;
  isSynthetic: boolean;
  isBridge: boolean;
  isAbstract: boolean;
  isNative: boolean;
  annotations: string[];
  hasEventHandler: boolean;
  exceptions: string[];
  code: ParsedCode | null;
  referencedMethods: Array<{ owner: string; name: string; descriptor: string; opcode: number }>;
  referencedFields: Array<{ owner: string; name: string; descriptor: string; opcode: number }>;
  referencedClasses: string[];
  referencedStrings: string[];
  hasInvokeDynamic: boolean;
}

export interface ParsedClass {
  magic: number;
  minorVersion: number;
  majorVersion: number;
  accessFlags: number;
  internalName: string;
  className: string; // dotted: com.example.Foo
  superInternalName: string | null;
  superName: string | null; // dotted
  interfaces: string[]; // dotted
  fields: Array<{ name: string; descriptor: string; accessFlags: number }>;
  methods: ParsedMethod[];
  annotations: string[];
  signature: string | null;
  allUtf8Constants: string[];
}

// Java Access Flags
export const ACC_PUBLIC = 0x0001;
export const ACC_PRIVATE = 0x0002;
export const ACC_PROTECTED = 0x0004;
export const ACC_STATIC = 0x0008;
export const ACC_FINAL = 0x0010;
export const ACC_SYNCHRONIZED = 0x0020;
export const ACC_BRIDGE = 0x0040;
export const ACC_VARARGS = 0x0080;
export const ACC_NATIVE = 0x0100;
export const ACC_INTERFACE = 0x0200;
export const ACC_ABSTRACT = 0x0400;
export const ACC_STRICT = 0x0800;
export const ACC_SYNTHETIC = 0x1000;
export const ACC_ANNOTATION = 0x2000;
export const ACC_ENUM = 0x4000;

/** Parse a raw classfile buffer into a structured ParsedClass model. */
export function parseClassFile(data: Buffer): ParsedClass | null {
  if (data.length < 10 || data.readUInt32BE(0) !== 0xcafebabe) return null;

  try {
    const minorVersion = data.readUInt16BE(4);
    const majorVersion = data.readUInt16BE(6);
    const cpCount = data.readUInt16BE(8);

    const utf8Map = new Map<number, string>();
    const classMap = new Map<number, number>(); // cpIdx -> nameIdx
    const stringMap = new Map<number, number>(); // cpIdx -> utf8Idx
    const intMap = new Map<number, number>(); // cpIdx -> int value
    const nameAndTypeMap = new Map<number, [number, number]>(); // cpIdx -> [nameIdx, descIdx]
    const memberRefMap = new Map<number, [number, number, number]>(); // cpIdx -> [tag, classIdx, ntIdx]
    const tagMap = new Map<number, number>();
    const allUtf8: string[] = [];

    let off = 10;
    for (let i = 1; i < cpCount; i++) {
      const tag = data.readUInt8(off);
      off += 1;
      tagMap.set(i, tag);
      switch (tag) {
        case 1: { // Utf8
          const len = data.readUInt16BE(off);
          off += 2;
          const s = data.toString('utf8', off, off + len);
          utf8Map.set(i, s);
          allUtf8.push(s);
          off += len;
          break;
        }
        case 3: // Integer
          intMap.set(i, data.readInt32BE(off));
          off += 4;
          break;
        case 4: // Float
          off += 4;
          break;
        case 5: // Long
        case 6: // Double
          off += 8;
          i += 1; // 2 slots
          break;
        case 7: // Class
          classMap.set(i, data.readUInt16BE(off));
          off += 2;
          break;
        case 8: // String
          stringMap.set(i, data.readUInt16BE(off));
          off += 2;
          break;
        case 9: // Fieldref
        case 10: // Methodref
        case 11: // InterfaceMethodref
          memberRefMap.set(i, [tag, data.readUInt16BE(off), data.readUInt16BE(off + 2)]);
          off += 4;
          break;
        case 12: // NameAndType
          nameAndTypeMap.set(i, [data.readUInt16BE(off), data.readUInt16BE(off + 2)]);
          off += 4;
          break;
        case 15: // MethodHandle
          off += 3;
          break;
        case 16: // MethodType
        case 19: // Module
        case 20: // Package
          off += 2;
          break;
        case 17: // Dynamic
        case 18: // InvokeDynamic
          off += 4;
          break;
        default:
          return null; // Unknown tag
      }
    }

    const resolveUtf8 = (idx: number): string | null => utf8Map.get(idx) ?? null;
    const resolveClass = (idx: number): string | null => {
      const nameIdx = classMap.get(idx);
      return nameIdx ? (utf8Map.get(nameIdx) ?? null) : null;
    };
    const resolveString = (idx: number): string | null => {
      const uIdx = stringMap.get(idx);
      return uIdx ? (utf8Map.get(uIdx) ?? null) : null;
    };
    const resolveInteger = (idx: number): number | null => intMap.get(idx) ?? null;
    const resolveNameAndType = (idx: number): { name: string; descriptor: string } | null => {
      const entry = nameAndTypeMap.get(idx);
      if (!entry) return null;
      const name = utf8Map.get(entry[0]);
      const descriptor = utf8Map.get(entry[1]);
      return name && descriptor ? { name, descriptor } : null;
    };
    const resolveMemberRef = (idx: number): { owner: string; name: string; descriptor: string } | null => {
      const entry = memberRefMap.get(idx);
      if (!entry) return null;
      const owner = resolveClass(entry[1]);
      const nt = resolveNameAndType(entry[2]);
      if (!owner || !nt) return null;
      return { owner, name: nt.name, descriptor: nt.descriptor };
    };

    const cp: ParsedConstantPool = {
      count: cpCount,
      resolveUtf8,
      resolveClass,
      resolveString,
      resolveInteger,
      resolveMemberRef,
      resolveNameAndType,
      tagAt: (i) => tagMap.get(i) ?? 0,
    };

    const accessFlags = data.readUInt16BE(off);
    off += 2;
    const thisClassIdx = data.readUInt16BE(off);
    off += 2;
    const thisClass = resolveClass(thisClassIdx) ?? 'Unknown';
    const className = thisClass.replace(/\//g, '.');

    const superClassIdx = data.readUInt16BE(off);
    off += 2;
    const superInternalName = superClassIdx > 0 ? resolveClass(superClassIdx) : null;
    const superName = superInternalName ? superInternalName.replace(/\//g, '.') : null;

    const ifaceCount = data.readUInt16BE(off);
    off += 2;
    const interfaces: string[] = [];
    for (let i = 0; i < ifaceCount; i++) {
      const iface = resolveClass(data.readUInt16BE(off));
      off += 2;
      if (iface) interfaces.push(iface.replace(/\//g, '.'));
    }

    // Fields
    const fieldsCount = data.readUInt16BE(off);
    off += 2;
    const fields: Array<{ name: string; descriptor: string; accessFlags: number }> = [];
    for (let i = 0; i < fieldsCount; i++) {
      const fAccess = data.readUInt16BE(off);
      const fNameIdx = data.readUInt16BE(off + 2);
      const fDescIdx = data.readUInt16BE(off + 4);
      const fAttrCount = data.readUInt16BE(off + 6);
      off += 8;
      fields.push({
        name: resolveUtf8(fNameIdx) ?? 'unknown',
        descriptor: resolveUtf8(fDescIdx) ?? '',
        accessFlags: fAccess,
      });
      for (let a = 0; a < fAttrCount; a++) {
        off += 2; // name
        const aLen = data.readUInt32BE(off);
        off += 4 + aLen;
      }
    }

    // Methods
    const methodsCount = data.readUInt16BE(off);
    off += 2;
    const methods: ParsedMethod[] = [];
    for (let i = 0; i < methodsCount; i++) {
      const mAccess = data.readUInt16BE(off);
      const mNameIdx = data.readUInt16BE(off + 2);
      const mDescIdx = data.readUInt16BE(off + 4);
      const mAttrCount = data.readUInt16BE(off + 6);
      off += 8;

      const mName = resolveUtf8(mNameIdx) ?? '<unnamed>';
      const mDesc = resolveUtf8(mDescIdx) ?? '()V';

      let code: ParsedCode | null = null;
      const annotations: string[] = [];
      const exceptions: string[] = [];
      const refMethods: Array<{ owner: string; name: string; descriptor: string; opcode: number }> = [];
      const refFields: Array<{ owner: string; name: string; descriptor: string; opcode: number }> = [];
      const refClasses: string[] = [];
      const refStrings: string[] = [];
      let hasInvokeDynamic = false;

      for (let a = 0; a < mAttrCount; a++) {
        const attrNameIdx = data.readUInt16BE(off);
        const attrName = resolveUtf8(attrNameIdx);
        const attrLen = data.readUInt32BE(off + 2);
        const attrBodyOff = off + 6;
        off += 6 + attrLen;

        if (attrName === 'Code' && (mAccess & (ACC_ABSTRACT | ACC_NATIVE)) === 0) {
          code = parseCodeBody(
            data,
            attrBodyOff,
            cp,
            refMethods,
            refFields,
            refClasses,
            refStrings,
          );
          if (code?.opcodes.includes(0xba)) hasInvokeDynamic = true;
        } else if (
          attrName === 'RuntimeVisibleAnnotations' ||
          attrName === 'RuntimeInvisibleAnnotations'
        ) {
          parseAnnotations(data, attrBodyOff, cp, annotations);
        } else if (attrName === 'Exceptions') {
          const exCount = data.readUInt16BE(attrBodyOff);
          for (let e = 0; e < exCount; e++) {
            const exClass = resolveClass(data.readUInt16BE(attrBodyOff + 2 + e * 2));
            if (exClass) exceptions.push(exClass.replace(/\//g, '.'));
          }
        }
      }

      const hasEventHandler = annotations.some((a) => a.includes('bukkit/event/EventHandler'));

      methods.push({
        name: mName,
        descriptor: mDesc,
        accessFlags: mAccess,
        isStatic: (mAccess & ACC_STATIC) !== 0,
        isSynthetic: (mAccess & ACC_SYNTHETIC) !== 0,
        isBridge: (mAccess & ACC_BRIDGE) !== 0,
        isAbstract: (mAccess & ACC_ABSTRACT) !== 0,
        isNative: (mAccess & ACC_NATIVE) !== 0,
        annotations,
        hasEventHandler,
        exceptions,
        code,
        referencedMethods: refMethods,
        referencedFields: refFields,
        referencedClasses: refClasses,
        referencedStrings: refStrings,
        hasInvokeDynamic,
      });
    }

    // Class Attributes
    const classAttrCount = data.readUInt16BE(off);
    off += 2;
    const classAnnotations: string[] = [];
    let classSignature: string | null = null;
    for (let a = 0; a < classAttrCount; a++) {
      const attrName = resolveUtf8(data.readUInt16BE(off));
      const attrLen = data.readUInt32BE(off + 2);
      const attrBodyOff = off + 6;
      off += 6 + attrLen;
      if (
        attrName === 'RuntimeVisibleAnnotations' ||
        attrName === 'RuntimeInvisibleAnnotations'
      ) {
        parseAnnotations(data, attrBodyOff, cp, classAnnotations);
      } else if (attrName === 'Signature' && attrLen === 2) {
        classSignature = resolveUtf8(data.readUInt16BE(attrBodyOff));
      }
    }

    return {
      magic: 0xcafebabe,
      minorVersion,
      majorVersion,
      accessFlags,
      internalName: thisClass,
      className,
      superInternalName,
      superName,
      interfaces,
      fields,
      methods,
      annotations: classAnnotations,
      signature: classSignature,
      allUtf8Constants: allUtf8,
    };
  } catch {
    return null;
  }
}

/** Parse JVM instructions and detect branches / loops / operand references. */
function parseCodeBody(
  data: Buffer,
  off: number,
  cp: ParsedConstantPool,
  refMethods: Array<{ owner: string; name: string; descriptor: string; opcode: number }>,
  refFields: Array<{ owner: string; name: string; descriptor: string; opcode: number }>,
  refClasses: string[],
  refStrings: string[],
): ParsedCode | null {
  try {
    const maxStack = data.readUInt16BE(off);
    const maxLocals = data.readUInt16BE(off + 2);
    const codeLength = data.readUInt32BE(off + 4);
    const codeStart = off + 8;
    const codeEnd = codeStart + codeLength;

    const opcodes: number[] = [];
    const unsupportedOpcodes: number[] = [];
    let hasBackwardBranch = false;
    let pc = codeStart;

    while (pc < codeEnd) {
      const relativePc = pc - codeStart;
      const op = data.readUInt8(pc);
      opcodes.push(op);

      let insnLen = 1;
      switch (op) {
        case 0x10: // bipush
        case 0x12: // ldc
        case 0x15: // iload
        case 0x16: // lload
        case 0x17: // fload
        case 0x18: // dload
        case 0x19: // aload
        case 0x36: // istore
        case 0x37: // lstore
        case 0x38: // fstore
        case 0x39: // dstore
        case 0x3a: // astore
        case 0xbc: // newarray
          if (op === 0x12) {
            const idx = data.readUInt8(pc + 1);
            const str = cp.resolveString(idx);
            if (str) refStrings.push(str);
            const cls = cp.resolveClass(idx);
            if (cls) refClasses.push(cls.replace(/\//g, '.'));
          }
          insnLen = 2;
          break;

        case 0x11: // sipush
        case 0x13: // ldc_w
        case 0x14: // ldc2_w
        case 0xbb: // new
        case 0xbd: // anewarray
        case 0xc0: // checkcast
        case 0xc1: // instanceof
          if (op === 0xbb || op === 0xbd || op === 0xc0 || op === 0xc1) {
            const c = cp.resolveClass(data.readUInt16BE(pc + 1));
            if (c) refClasses.push(c.replace(/\//g, '.'));
          } else if (op === 0x13 || op === 0x14) {
            const idx = data.readUInt16BE(pc + 1);
            const str = cp.resolveString(idx);
            if (str) refStrings.push(str);
          }
          insnLen = 3;
          break;

        case 0x84: // iinc
          insnLen = 3;
          break;

        case 0x99: // ifeq
        case 0x9a: // ifne
        case 0x9b: // iflt
        case 0x9c: // ifge
        case 0x9d: // ifgt
        case 0x9e: // ifle
        case 0x9f: // if_icmpeq
        case 0xa0: // if_icmpne
        case 0xa1: // if_icmplt
        case 0xa2: // if_icmpge
        case 0xa3: // if_icmpgt
        case 0xa4: // if_icmple
        case 0xa5: // if_acmpeq
        case 0xa6: // if_acmpne
        case 0xa7: // goto
        case 0xa8: // jsr
        case 0xc6: // ifnull
        case 0xc7: // ifnonnull
          {
            const offset = data.readInt16BE(pc + 1);
            if (offset <= 0) hasBackwardBranch = true;
            insnLen = 3;
          }
          break;

        case 0xb2: // getstatic
        case 0xb3: // putstatic
        case 0xb4: // getfield
        case 0xb5: // putfield
          {
            const f = cp.resolveMemberRef(data.readUInt16BE(pc + 1));
            if (f) refFields.push({ ...f, opcode: op });
            insnLen = 3;
          }
          break;

        case 0xb6: // invokevirtual
        case 0xb7: // invokespecial
        case 0xb8: // invokestatic
          {
            const m = cp.resolveMemberRef(data.readUInt16BE(pc + 1));
            if (m) refMethods.push({ ...m, opcode: op });
            insnLen = 3;
          }
          break;

        case 0xb9: // invokeinterface
          {
            const m = cp.resolveMemberRef(data.readUInt16BE(pc + 1));
            if (m) refMethods.push({ ...m, opcode: op });
            insnLen = 5;
          }
          break;

        case 0xba: // invokedynamic
          insnLen = 5;
          break;

        case 0xc5: // multianewarray
          insnLen = 4;
          break;

        case 0xc8: // goto_w
        case 0xc9: // jsr_w
          {
            const offset = data.readInt32BE(pc + 1);
            if (offset <= 0) hasBackwardBranch = true;
            insnLen = 5;
          }
          break;

        case 0xaa: // tableswitch
          {
            const pad = (4 - ((relativePc + 1) % 4)) % 4;
            const tablePc = pc + 1 + pad;
            const low = data.readInt32BE(tablePc + 4);
            const high = data.readInt32BE(tablePc + 8);
            const numOffsets = high - low + 1;
            insnLen = 1 + pad + 12 + numOffsets * 4;
          }
          break;

        case 0xab: // lookupswitch
          {
            const pad = (4 - ((relativePc + 1) % 4)) % 4;
            const tablePc = pc + 1 + pad;
            const npairs = data.readInt32BE(tablePc + 4);
            insnLen = 1 + pad + 8 + npairs * 8;
          }
          break;

        case 0xc4: // wide
          {
            const wideOp = data.readUInt8(pc + 1);
            insnLen = wideOp === 0x84 ? 6 : 4;
          }
          break;

        default:
          insnLen = 1;
          break;
      }

      pc += insnLen;
    }

    const exTableOff = codeEnd;
    const tryCatchBlocks = data.readUInt16BE(exTableOff);

    return {
      maxStack,
      maxLocals,
      codeLength,
      opcodes,
      instructionCount: opcodes.length,
      tryCatchBlocks,
      hasBackwardBranch,
      unsupportedOpcodes,
    };
  } catch {
    return null;
  }
}

/** Parse annotation type descriptors from RuntimeVisibleAnnotations attribute. */
function parseAnnotations(
  data: Buffer,
  off: number,
  cp: ParsedConstantPool,
  out: string[],
): void {
  try {
    const count = data.readUInt16BE(off);
    let p = off + 2;
    for (let i = 0; i < count; i++) {
      if (p >= data.length) break;
      const typeIdx = data.readUInt16BE(p);
      p += 2;
      const desc = cp.resolveUtf8(typeIdx);
      if (desc) out.push(desc);
      p = skipAnnotationElementPairs(data, p);
    }
  } catch {
    // Gracefully return whatever was parsed
  }
}

/** Skips annotation element pairs in byte stream. */
function skipAnnotationElementPairs(data: Buffer, off: number): number {
  try {
    if (off >= data.length) return off;
    const numPairs = data.readUInt16BE(off);
    let p = off + 2;
    for (let i = 0; i < numPairs; i++) {
      p += 2; // element_name_index
      p = skipElementValue(data, p);
    }
    return p;
  } catch {
    return data.length;
  }
}

function skipElementValue(data: Buffer, off: number): number {
  if (off >= data.length) return off;
  const tag = String.fromCharCode(data.readUInt8(off));
  let p = off + 1;
  switch (tag) {
    case 'B':
    case 'C':
    case 'D':
    case 'F':
    case 'I':
    case 'J':
    case 'S':
    case 'Z':
    case 's':
    case 'c':
      return p + 2;
    case 'e':
      return p + 4; // enum: type_name_index (2) + const_name_index (2)
    case '@':
      p += 2; // type_index
      return skipAnnotationElementPairs(data, p);
    case '[': {
      const numValues = data.readUInt16BE(p);
      p += 2;
      for (let i = 0; i < numValues; i++) p = skipElementValue(data, p);
      return p;
    }
    default:
      return p;
  }
}
