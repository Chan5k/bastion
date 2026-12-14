/**
 * Minimal JVM .class file parser — enough to extract the facts the security
 * analyzer measures: the class/method/field names and the string *literals*
 * (CONSTANT_String entries, i.e. real string constants — not type descriptors
 * or symbol names). This is a real parser over the classfile format, not a
 * heuristic scan.
 *
 * Reference: JVMS §4 (constant pool + class structure).
 */

export interface ParsedClass {
  className: string; // e.g. com/acme/Foo
  methodNames: string[];
  fieldNames: string[];
  /** Actual string literals (CONSTANT_String → CONSTANT_Utf8). */
  stringLiterals: string[];
}

const TAG = {
  Utf8: 1,
  Integer: 3,
  Float: 4,
  Long: 5,
  Double: 6,
  Class: 7,
  String: 8,
  Fieldref: 9,
  Methodref: 10,
  InterfaceMethodref: 11,
  NameAndType: 12,
  MethodHandle: 15,
  MethodType: 16,
  Dynamic: 17,
  InvokeDynamic: 18,
  Module: 19,
  Package: 20,
} as const;

class Reader {
  private o = 0;
  constructor(private readonly b: Buffer) {}
  u1() {
    return this.b.readUInt8(this.o++);
  }
  u2() {
    const v = this.b.readUInt16BE(this.o);
    this.o += 2;
    return v;
  }
  u4() {
    const v = this.b.readUInt32BE(this.o);
    this.o += 4;
    return v;
  }
  bytes(n: number) {
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }
  skip(n: number) {
    this.o += n;
  }
}

/** Returns null if the buffer is not a well-formed classfile. */
export function parseClass(buf: Buffer): ParsedClass | null {
  try {
    const r = new Reader(buf);
    if (r.u4() !== 0xcafebabe) return null;
    r.u2(); // minor
    r.u2(); // major
    const cpCount = r.u2();

    const utf8: (string | undefined)[] = new Array(cpCount);
    const classNameIndex: (number | undefined)[] = new Array(cpCount);
    const stringUtf8Index: (number | undefined)[] = new Array(cpCount);

    for (let i = 1; i < cpCount; i++) {
      const tag = r.u1();
      switch (tag) {
        case TAG.Utf8: {
          const len = r.u2();
          utf8[i] = r.bytes(len).toString('utf8');
          break;
        }
        case TAG.Class:
        case TAG.Module:
        case TAG.Package:
          classNameIndex[i] = r.u2();
          break;
        case TAG.String:
          stringUtf8Index[i] = r.u2();
          break;
        case TAG.MethodType:
          r.u2();
          break;
        case TAG.MethodHandle:
          r.skip(3);
          break;
        case TAG.Integer:
        case TAG.Float:
        case TAG.Fieldref:
        case TAG.Methodref:
        case TAG.InterfaceMethodref:
        case TAG.NameAndType:
        case TAG.Dynamic:
        case TAG.InvokeDynamic:
          r.skip(4);
          break;
        case TAG.Long:
        case TAG.Double:
          r.skip(8);
          i++; // long/double take two cp slots
          break;
        default:
          return null; // unknown tag → give up on this class
      }
    }

    r.u2(); // access_flags
    const thisClass = r.u2();
    r.u2(); // super_class
    const ifaceCount = r.u2();
    r.skip(ifaceCount * 2);

    const readMembers = (): string[] => {
      const count = r.u2();
      const names: string[] = [];
      for (let m = 0; m < count; m++) {
        r.u2(); // access_flags
        const nameIndex = r.u2();
        r.u2(); // descriptor_index
        const attrCount = r.u2();
        for (let a = 0; a < attrCount; a++) {
          r.u2(); // attr name index
          const len = r.u4();
          r.skip(len);
        }
        const name = utf8[nameIndex];
        if (name) names.push(name);
      }
      return names;
    };

    const fieldNames = readMembers();
    const methodNames = readMembers();

    // String literals: every CONSTANT_String → its Utf8 value.
    const stringLiterals: string[] = [];
    for (let i = 1; i < cpCount; i++) {
      const idx = stringUtf8Index[i];
      if (idx !== undefined && utf8[idx] !== undefined) stringLiterals.push(utf8[idx]!);
    }

    const classUtf8 = classNameIndex[thisClass];
    const className = classUtf8 !== undefined ? (utf8[classUtf8] ?? '') : '';

    return { className, methodNames, fieldNames, stringLiterals };
  } catch {
    return null;
  }
}
