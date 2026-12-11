import type { StandardSchemaV1 } from '@standard-schema/spec';
import {
  SchemaError,
  type NativeSchemaIR,
  type SchemaDef,
  type SchemaIssue,
  type SchemaLike,
} from './types.js';

export const FAIL = Symbol('rpp.schema.fail');

export const EMAIL_RE = /^[\w.%'+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
export const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isUploadedFile(v: unknown): v is {
  name: string;
  filename: string;
  contentType: string;
  size: number;
  data: Uint8Array;
} {
  return (
    typeof v === 'object' &&
    v !== null &&
    'data' in v &&
    (v as any).data instanceof Uint8Array &&
    typeof (v as any).filename === 'string' &&
    typeof (v as any).contentType === 'string' &&
    typeof (v as any).size === 'number'
  );
}

export function matchesMime(contentType: string, allowed: readonly string[]): boolean {
  const base = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  for (let i = 0; i < allowed.length; i++) {
    const pattern = allowed[i]!.toLowerCase();
    if (pattern === base) return true;
    if (pattern.endsWith('/*')) {
      const prefix = pattern.slice(0, -1);
      if (base.startsWith(prefix)) return true;
    }
  }
  return false;
}

export function isValidUrl(val: string): boolean {
  return URL.canParse(val);
}

/**
 * Fast JSON string escaper. For typical ASCII strings without quotes,
 * backslashes, or control characters (< 0x20), avoids JSON.stringify overhead.
 */
export function escStr(str: string): string {
  const len = str.length;
  if (len === 0) return '""';
  if (len > 256) return JSON.stringify(str);
  for (let i = 0; i < len; i++) {
    const c = str.charCodeAt(i);
    if (c < 32 || c === 34 || c === 92 || (c >= 0xd800 && c <= 0xdfff)) {
      return JSON.stringify(str);
    }
  }
  return `"${str}"`;
}

export interface CompiledSchema<Output> {
  is: (v: unknown) => v is Output;
  parse: (v: unknown) => Output;
  validate: (v: unknown) => StandardSchemaV1.Result<Output>;
  collect: (v: unknown) => SchemaIssue[];
  stringify: (v: Output) => string;
  fastParse: (v: unknown) => Output | typeof FAIL;
}

class CodeBuilder {
  private varCounter = 0;
  private extNames: string[] = [];
  private extValues: unknown[] = [];

  nextVar(prefix = 'v'): string {
    return `${prefix}${this.varCounter++}`;
  }

  addExt(prefix: string, val: unknown): string {
    const name = `${prefix}${this.extNames.length}`;
    this.extNames.push(name);
    this.extValues.push(val);
    return name;
  }

  build<T extends Function>(argNames: string[], body: string): T {
    const factory = new Function(...this.extNames, `return function(${argNames.join(', ')}) {\n${body}\n};`);
    return factory(...this.extValues) as T;
  }
}

const IDENT_KEY_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function safePropAccess(objExpr: string, key: string): string {
  if (IDENT_KEY_RE.test(key) && key !== '__proto__') {
    return `${objExpr}.${key}`;
  }
  return `${objExpr}[${JSON.stringify(key)}]`;
}

function safePropLiteralKey(key: string): string {
  if (key === '__proto__') {
    return `["__proto__"]`;
  }
  return JSON.stringify(key);
}

function isPurePassthrough(def: SchemaDef): boolean {
  switch (def.kind) {
    case 'string':
      if (def.coerce) return false;
      return !def.checks.some(
        (c) => c.kind === 'trim' || c.kind === 'toLowerCase' || c.kind === 'toUpperCase',
      );
    case 'number':
      return !def.coerce;
    case 'boolean':
    case 'bigint':
    case 'date':
      return !def.coerce;
    case 'binary':
    case 'file':
    case 'null':
    case 'undefined':
    case 'any':
    case 'unknown':
    case 'never':
    case 'literal':
    case 'enum':
      return true;
    case 'object':
      if (def.unknownKeys === 'strip') return false;
      return Object.values(def.shape).every((s) => isPurePassthrough(s._def));
    case 'array':
      return isPurePassthrough(def.item._def);
    case 'tuple':
      return def.items.every((s) => isPurePassthrough(s._def));
    case 'record':
      return isPurePassthrough(def.key._def) && isPurePassthrough(def.value._def);
    case 'union':
    case 'discriminatedUnion':
      return def.options.every((s) => isPurePassthrough(s._def));
    case 'intersection':
      return false;
    case 'optional':
    case 'nullable':
      return isPurePassthrough(def.inner._def);
    case 'default':
    case 'transform':
    case 'lazy':
      return false;
    case 'pipe':
      return isPurePassthrough(def.from._def) && isPurePassthrough(def.to._def);
    case 'refine':
      return isPurePassthrough(def.inner._def);
  }
}

function emitFastExpr(
  cb: CodeBuilder,
  def: SchemaDef,
  inExpr: string,
  outVar: string,
  failStmt: string,
  lines: string[],
  pureMode: boolean,
): void {
  switch (def.kind) {
    case 'any':
    case 'unknown': {
      if (!pureMode) lines.push(`let ${outVar} = ${inExpr};`);
      return;
    }
    case 'never': {
      lines.push(failStmt);
      return;
    }
    case 'null': {
      lines.push(`if (${inExpr} !== null) ${failStmt}`);
      if (!pureMode) lines.push(`const ${outVar} = null;`);
      return;
    }
    case 'undefined': {
      lines.push(`if (${inExpr} !== undefined) ${failStmt}`);
      if (!pureMode) lines.push(`const ${outVar} = undefined;`);
      return;
    }
    case 'literal': {
      const lit = JSON.stringify(def.value);
      lines.push(`if (${inExpr} !== ${lit}) ${failStmt}`);
      if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      return;
    }
    case 'enum': {
      if (def.values.length === 0) {
        lines.push(failStmt);
        return;
      }
      if (def.values.length <= 8) {
        const cond = def.values.map((val) => `${inExpr} !== ${JSON.stringify(val)}`).join(' && ');
        lines.push(`if (${cond}) ${failStmt}`);
      } else {
        const setName = cb.addExt('set', new Set(def.values));
        lines.push(`if (typeof ${inExpr} !== "string" || !${setName}.has(${inExpr})) ${failStmt}`);
      }
      if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      return;
    }
    case 'boolean': {
      if (def.coerce) {
        lines.push(`let ${outVar};`);
        lines.push(`if (typeof ${inExpr} === "boolean") ${outVar} = ${inExpr};`);
        lines.push(
          `else if (${inExpr} === "true" || ${inExpr} === "1" || ${inExpr} === 1) ${outVar} = true;`,
        );
        lines.push(
          `else if (${inExpr} === "false" || ${inExpr} === "0" || ${inExpr} === 0 || ${inExpr} === "") ${outVar} = false;`,
        );
        lines.push(`else ${failStmt}`);
      } else {
        lines.push(`if (typeof ${inExpr} !== "boolean") ${failStmt}`);
        if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      }
      return;
    }
    case 'bigint': {
      if (def.coerce) {
        lines.push(`let ${outVar};`);
        lines.push(`if (typeof ${inExpr} === "bigint") ${outVar} = ${inExpr};`);
        lines.push(
          `else if (typeof ${inExpr} === "number" && Number.isInteger(${inExpr})) ${outVar} = BigInt(${inExpr});`,
        );
        lines.push(
          `else if (typeof ${inExpr} === "string" && ${inExpr}.length > 0) { try { ${outVar} = BigInt(${inExpr}); } catch { ${failStmt} } }`,
        );
        lines.push(`else ${failStmt}`);
      } else {
        lines.push(`if (typeof ${inExpr} !== "bigint") ${failStmt}`);
        if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      }
      return;
    }
    case 'string': {
      const hasStringTransform = def.checks.some(
        (c) => c.kind === 'trim' || c.kind === 'toLowerCase' || c.kind === 'toUpperCase',
      );
      let target = inExpr;
      if (def.coerce) {
        lines.push(`let ${outVar};`);
        lines.push(
          `if (typeof ${inExpr} === "string") ${outVar} = ${inExpr}; else if (typeof ${inExpr} === "number" || typeof ${inExpr} === "boolean" || typeof ${inExpr} === "bigint") ${outVar} = String(${inExpr}); else ${failStmt}`,
        );
        target = outVar;
      } else if (hasStringTransform) {
        lines.push(`if (typeof ${inExpr} !== "string") ${failStmt}`);
        lines.push(`let ${outVar} = ${inExpr};`);
        target = outVar;
      } else {
        lines.push(`if (typeof ${inExpr} !== "string") ${failStmt}`);
        if (!pureMode) {
          lines.push(`const ${outVar} = ${inExpr};`);
          target = outVar;
        }
      }
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'trim':
            lines.push(`${target} = ${target}.trim();`);
            break;
          case 'toLowerCase':
            lines.push(`${target} = ${target}.toLowerCase();`);
            break;
          case 'toUpperCase':
            lines.push(`${target} = ${target}.toUpperCase();`);
            break;
          case 'min':
            lines.push(`if (${target}.length < ${chk.value as number}) ${failStmt}`);
            break;
          case 'max':
            lines.push(`if (${target}.length > ${chk.value as number}) ${failStmt}`);
            break;
          case 'length':
            lines.push(`if (${target}.length !== ${chk.value as number}) ${failStmt}`);
            break;
          case 'email': {
            const reName = cb.addExt('re', EMAIL_RE);
            lines.push(`if (!${reName}.test(${target})) ${failStmt}`);
            break;
          }
          case 'uuid': {
            const reName = cb.addExt('re', UUID_RE);
            lines.push(`if (!${reName}.test(${target})) ${failStmt}`);
            break;
          }
          case 'url': {
            const fnName = cb.addExt('fn', isValidUrl);
            lines.push(`if (!${fnName}(${target})) ${failStmt}`);
            break;
          }
          case 'regex': {
            const re = chk.value as RegExp;
            const safeRe = re.global || re.sticky ? new RegExp(re.source, re.flags.replace(/[gy]/g, '')) : re;
            const reName = cb.addExt('re', safeRe);
            lines.push(`if (!${reName}.test(${target})) ${failStmt}`);
            break;
          }
          case 'startsWith':
            lines.push(`if (!${target}.startsWith(${JSON.stringify(chk.value as string)})) ${failStmt}`);
            break;
          case 'endsWith':
            lines.push(`if (!${target}.endsWith(${JSON.stringify(chk.value as string)})) ${failStmt}`);
            break;
          case 'includes':
            lines.push(`if (!${target}.includes(${JSON.stringify(chk.value as string)})) ${failStmt}`);
            break;
        }
      }
      return;
    }
    case 'number': {
      let target = inExpr;
      const hasIntCheck = def.checks.some((c) => c.kind === 'int');
      if (def.coerce) {
        lines.push(`let ${outVar};`);
        lines.push(`if (typeof ${inExpr} === "number") ${outVar} = ${inExpr};`);
        lines.push(
          `else if (typeof ${inExpr} === "string" && ${inExpr}.length > 0) ${outVar} = Number(${inExpr});`,
        );
        lines.push(`else ${failStmt}`);
        if (!hasIntCheck) {
          lines.push(`if (${outVar} !== ${outVar}) ${failStmt}`);
        }
        target = outVar;
      } else {
        if (hasIntCheck) {
          lines.push(`if (typeof ${inExpr} !== "number") ${failStmt}`);
        } else {
          lines.push(`if (typeof ${inExpr} !== "number" || ${inExpr} !== ${inExpr}) ${failStmt}`);
        }
        if (!pureMode) {
          lines.push(`const ${outVar} = ${inExpr};`);
          target = outVar;
        }
      }
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'min':
            lines.push(`if (${target} < ${chk.value as number}) ${failStmt}`);
            break;
          case 'max':
            lines.push(`if (${target} > ${chk.value as number}) ${failStmt}`);
            break;
          case 'gt':
            lines.push(`if (${target} <= ${chk.value as number}) ${failStmt}`);
            break;
          case 'lt':
            lines.push(`if (${target} >= ${chk.value as number}) ${failStmt}`);
            break;
          case 'int':
            lines.push(`if ((${target} | 0) !== ${target} && ${target} % 1 !== 0) ${failStmt}`);
            break;
          case 'finite':
            lines.push(`if (!Number.isFinite(${target})) ${failStmt}`);
            break;
          case 'multipleOf':
            lines.push(`if (${target} % ${chk.value as number} !== 0) ${failStmt}`);
            break;
        }
      }
      return;
    }
    case 'date': {
      let target = inExpr;
      if (def.coerce) {
        lines.push(`let ${outVar};`);
        lines.push(`if (${inExpr} instanceof Date) ${outVar} = ${inExpr};`);
        lines.push(
          `else if (typeof ${inExpr} === "string" || typeof ${inExpr} === "number") ${outVar} = new Date(${inExpr});`,
        );
        lines.push(`else ${failStmt}`);
        lines.push(`if (Number.isNaN(${outVar}.getTime())) ${failStmt}`);
        target = outVar;
      } else {
        lines.push(`if (!(${inExpr} instanceof Date) || Number.isNaN(${inExpr}.getTime())) ${failStmt}`);
        if (!pureMode) {
          lines.push(`const ${outVar} = ${inExpr};`);
          target = outVar;
        }
      }
      for (const chk of def.checks) {
        if (chk.kind === 'min') {
          lines.push(`if (${target}.getTime() < ${chk.value}) ${failStmt}`);
        } else if (chk.kind === 'max') {
          lines.push(`if (${target}.getTime() > ${chk.value}) ${failStmt}`);
        }
      }
      return;
    }
    case 'binary': {
      lines.push(`if (!(${inExpr} instanceof Uint8Array)) ${failStmt}`);
      for (const chk of def.checks) {
        if (chk.kind === 'minBytes') {
          lines.push(`if (${inExpr}.byteLength < ${chk.value}) ${failStmt}`);
        } else if (chk.kind === 'maxBytes') {
          lines.push(`if (${inExpr}.byteLength > ${chk.value}) ${failStmt}`);
        } else if (chk.kind === 'exactBytes') {
          lines.push(`if (${inExpr}.byteLength !== ${chk.value}) ${failStmt}`);
        }
      }
      if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      return;
    }
    case 'file': {
      const isFileRef = cb.addExt('isFile', isUploadedFile);
      lines.push(`if (!${isFileRef}(${inExpr})) ${failStmt}`);
      for (const chk of def.checks) {
        if (chk.kind === 'minSize') {
          lines.push(`if (${inExpr}.size < ${chk.value as number}) ${failStmt}`);
        } else if (chk.kind === 'maxSize') {
          lines.push(`if (${inExpr}.size > ${chk.value as number}) ${failStmt}`);
        } else if (chk.kind === 'mime') {
          const mimeFnRef = cb.addExt('mimeFn', matchesMime);
          const allowedRef = cb.addExt('mimes', chk.value as readonly string[]);
          lines.push(`if (!${mimeFnRef}(${inExpr}.contentType, ${allowedRef})) ${failStmt}`);
        }
      }
      if (!pureMode) lines.push(`const ${outVar} = ${inExpr};`);
      return;
    }
    case 'optional': {
      if (pureMode) {
        lines.push(`if (${inExpr} !== undefined) {`);
        emitFastExpr(cb, def.inner._def, inExpr, outVar, failStmt, lines, true);
        lines.push(`}`);
      } else {
        lines.push(`let ${outVar};`);
        lines.push(`if (${inExpr} !== undefined) {`);
        const innerOut = cb.nextVar('io');
        emitFastExpr(cb, def.inner._def, inExpr, innerOut, failStmt, lines, false);
        lines.push(`${outVar} = ${innerOut};`);
        lines.push(`}`);
      }
      return;
    }
    case 'nullable': {
      if (pureMode) {
        lines.push(`if (${inExpr} !== null) {`);
        emitFastExpr(cb, def.inner._def, inExpr, outVar, failStmt, lines, true);
        lines.push(`}`);
      } else {
        lines.push(`let ${outVar} = null;`);
        lines.push(`if (${inExpr} !== null) {`);
        const innerOut = cb.nextVar('no');
        emitFastExpr(cb, def.inner._def, inExpr, innerOut, failStmt, lines, false);
        lines.push(`${outVar} = ${innerOut};`);
        lines.push(`}`);
      }
      return;
    }
    case 'default': {
      const hasFn = typeof def.defaultValue === 'function';
      const defRef = cb.addExt('defVal', def.defaultValue);
      lines.push(`let ${outVar};`);
      lines.push(`if (${inExpr} === undefined) {`);
      lines.push(`${outVar} = ${hasFn ? `${defRef}()` : defRef};`);
      lines.push(`} else {`);
      const innerOut = cb.nextVar('do');
      emitFastExpr(cb, def.inner._def, inExpr, innerOut, failStmt, lines, false);
      lines.push(`${outVar} = ${innerOut};`);
      lines.push(`}`);
      return;
    }
    case 'transform': {
      const innerOut = cb.nextVar('to');
      emitFastExpr(cb, def.inner._def, inExpr, innerOut, failStmt, lines, false);
      const fnRef = cb.addExt('tx', def.fn);
      lines.push(`const ${outVar} = ${fnRef}(${innerOut});`);
      return;
    }
    case 'refine': {
      const innerOut = pureMode ? inExpr : cb.nextVar('ro');
      emitFastExpr(cb, def.inner._def, inExpr, innerOut, failStmt, lines, pureMode);
      const fnRef = cb.addExt('ref', def.fn);
      lines.push(`if (!${fnRef}(${innerOut})) ${failStmt}`);
      if (!pureMode) lines.push(`const ${outVar} = ${innerOut};`);
      return;
    }
    case 'object': {
      lines.push(`if (typeof ${inExpr} !== "object" || ${inExpr} === null || Array.isArray(${inExpr})) ${failStmt}`);
      const entries = Object.entries(def.shape);
      const propVars: Array<{ key: string; varName: string; isOptional: boolean }> = [];

      for (const [key, fieldSchema] of entries) {
        const rawVar = cb.nextVar('f');
        const fieldOut = cb.nextVar('fo');
        lines.push(`const ${rawVar} = ${safePropAccess(inExpr, key)};`);
        emitFastExpr(cb, fieldSchema._def, rawVar, fieldOut, failStmt, lines, pureMode);
        const isOpt = fieldSchema._def.kind === 'optional';
        propVars.push({ key, varName: pureMode ? rawVar : fieldOut, isOptional: isOpt });
      }

      if (def.unknownKeys === 'strict') {
        const expectedVar = cb.nextVar('ec');
        const actualVar = cb.nextVar('ac');
        const kVar = cb.nextVar('k');
        lines.push(`let ${expectedVar} = 0;`);
        for (const p of propVars) {
          lines.push(`if (${JSON.stringify(p.key)} in ${inExpr}) ${expectedVar}++;`);
        }
        lines.push(`let ${actualVar} = 0;`);
        lines.push(`for (const ${kVar} in ${inExpr}) ${actualVar}++;`);
        lines.push(`if (${actualVar} !== ${expectedVar}) ${failStmt}`);
      }

      if (!pureMode) {
        if (def.unknownKeys === 'passthrough') {
          lines.push(`const ${outVar} = { ...${inExpr} };`);
          for (const p of propVars) {
            if (p.isOptional) {
              lines.push(`if (${p.varName} !== undefined) ${safePropAccess(outVar, p.key)} = ${p.varName};`);
            } else {
              lines.push(`${safePropAccess(outVar, p.key)} = ${p.varName};`);
            }
          }
        } else {
          // Strip or strict: build fixed-shape object literal for V8 hidden-class fast path!
          const requiredProps = propVars.filter((p) => !p.isOptional);
          const optionalProps = propVars.filter((p) => p.isOptional);
          const litEntries = requiredProps
            .map((p) => `${safePropLiteralKey(p.key)}: ${p.varName}`)
            .join(', ');
          lines.push(`const ${outVar} = { ${litEntries} };`);
          for (const p of optionalProps) {
            lines.push(`if (${p.varName} !== undefined) ${safePropAccess(outVar, p.key)} = ${p.varName};`);
          }
        }
      }
      return;
    }
    case 'array': {
      lines.push(`if (!Array.isArray(${inExpr})) ${failStmt}`);
      const lenVar = cb.nextVar('len');
      lines.push(`const ${lenVar} = ${inExpr}.length;`);
      for (const chk of def.checks) {
        if (chk.kind === 'min') lines.push(`if (${lenVar} < ${chk.value}) ${failStmt}`);
        else if (chk.kind === 'max') lines.push(`if (${lenVar} > ${chk.value}) ${failStmt}`);
        else if (chk.kind === 'length') lines.push(`if (${lenVar} !== ${chk.value}) ${failStmt}`);
      }
      const idxVar = cb.nextVar('i');
      const itemPure = pureMode || isPurePassthrough(def.item._def);
      if (itemPure && pureMode) {
        lines.push(`for (let ${idxVar} = 0; ${idxVar} < ${lenVar}; ${idxVar}++) {`);
        const elVar = cb.nextVar('el');
        lines.push(`const ${elVar} = ${inExpr}[${idxVar}];`);
        emitFastExpr(cb, def.item._def, elVar, elVar, failStmt, lines, true);
        lines.push(`}`);
      } else if (itemPure) {
        lines.push(`for (let ${idxVar} = 0; ${idxVar} < ${lenVar}; ${idxVar}++) {`);
        const elVar = cb.nextVar('el');
        lines.push(`const ${elVar} = ${inExpr}[${idxVar}];`);
        emitFastExpr(cb, def.item._def, elVar, elVar, failStmt, lines, true);
        lines.push(`}`);
        lines.push(`const ${outVar} = ${inExpr};`);
      } else {
        lines.push(`const ${outVar} = new Array(${lenVar});`);
        lines.push(`for (let ${idxVar} = 0; ${idxVar} < ${lenVar}; ${idxVar}++) {`);
        const elVar = cb.nextVar('el');
        const elOut = cb.nextVar('eo');
        lines.push(`const ${elVar} = ${inExpr}[${idxVar}];`);
        emitFastExpr(cb, def.item._def, elVar, elOut, failStmt, lines, false);
        lines.push(`${outVar}[${idxVar}] = ${elOut};`);
        lines.push(`}`);
      }
      return;
    }
    case 'tuple': {
      lines.push(`if (!Array.isArray(${inExpr}) || ${inExpr}.length !== ${def.items.length}) ${failStmt}`);
      const outItems: string[] = [];
      for (let i = 0; i < def.items.length; i++) {
        const elVar = cb.nextVar('te');
        const elOut = cb.nextVar('to');
        lines.push(`const ${elVar} = ${inExpr}[${i}];`);
        emitFastExpr(cb, def.items[i]!._def, elVar, elOut, failStmt, lines, pureMode);
        outItems.push(pureMode ? elVar : elOut);
      }
      if (!pureMode) {
        lines.push(`const ${outVar} = [${outItems.join(', ')}];`);
      }
      return;
    }
    case 'record': {
      lines.push(`if (typeof ${inExpr} !== "object" || ${inExpr} === null || Array.isArray(${inExpr})) ${failStmt}`);
      const kVar = cb.nextVar('rk');
      const vVar = cb.nextVar('rv');
      const kOut = cb.nextVar('rko');
      const vOut = cb.nextVar('rvo');
      if (!pureMode) lines.push(`const ${outVar} = {};`);
      lines.push(`for (const ${kVar} in ${inExpr}) {`);
      lines.push(`const ${vVar} = ${inExpr}[${kVar}];`);
      emitFastExpr(cb, def.key._def, kVar, kOut, failStmt, lines, pureMode);
      emitFastExpr(cb, def.value._def, vVar, vOut, failStmt, lines, pureMode);
      if (!pureMode) {
        lines.push(`if (${kOut} !== "__proto__") ${outVar}[${kOut}] = ${vOut};`);
      }
      lines.push(`}`);
      return;
    }
    case 'discriminatedUnion': {
      lines.push(`if (typeof ${inExpr} !== "object" || ${inExpr} === null || Array.isArray(${inExpr})) ${failStmt}`);
      const discVar = cb.nextVar('disc');
      lines.push(`const ${discVar} = ${safePropAccess(inExpr, def.discriminator)};`);
      if (!pureMode) lines.push(`let ${outVar};`);
      lines.push(`switch (${discVar}) {`);
      for (const [discVal, optSchema] of def.map.entries()) {
        lines.push(`case ${JSON.stringify(discVal)}: {`);
        const optOut = cb.nextVar('duo');
        emitFastExpr(cb, optSchema._def, inExpr, optOut, failStmt, lines, pureMode);
        if (!pureMode) lines.push(`${outVar} = ${optOut};`);
        lines.push(`break; }`);
      }
      lines.push(`default: ${failStmt}`);
      lines.push(`}`);
      return;
    }
    case 'union': {
      const failSymRef = cb.addExt('FAIL', FAIL);
      if (pureMode) {
        const okVar = cb.nextVar('uok');
        lines.push(`let ${okVar} = false;`);
        for (const opt of def.options) {
          const fnRef = cb.addExt('uopt', compileSchema(opt).is);
          lines.push(`if (!${okVar} && ${fnRef}(${inExpr})) ${okVar} = true;`);
        }
        lines.push(`if (!${okVar}) ${failStmt}`);
      } else {
        lines.push(`let ${outVar} = ${failSymRef};`);
        for (const opt of def.options) {
          const fnRef = cb.addExt('uopt', compileSchema(opt).fastParse);
          lines.push(`if (${outVar} === ${failSymRef}) ${outVar} = ${fnRef}(${inExpr});`);
        }
        lines.push(`if (${outVar} === ${failSymRef}) ${failStmt}`);
      }
      return;
    }
    case 'intersection': {
      const lOut = cb.nextVar('il');
      const rOut = cb.nextVar('ir');
      emitFastExpr(cb, def.left._def, inExpr, lOut, failStmt, lines, false);
      emitFastExpr(cb, def.right._def, inExpr, rOut, failStmt, lines, false);
      lines.push(
        `const ${outVar} = (typeof ${lOut} === "object" && ${lOut} !== null && typeof ${rOut} === "object" && ${rOut} !== null) ? Object.assign({}, ${lOut}, ${rOut}) : ${rOut};`,
      );
      return;
    }
    case 'pipe': {
      const midVar = cb.nextVar('pm');
      emitFastExpr(cb, def.from._def, inExpr, midVar, failStmt, lines, false);
      emitFastExpr(cb, def.to._def, midVar, outVar, failStmt, lines, pureMode);
      return;
    }
    case 'lazy': {
      const holder = {
        c: undefined as CompiledSchema<any> | undefined,
        get: def.getter,
      };
      const holderRef = cb.addExt('lz', holder);
      const compileRef = cb.addExt('cmp', compileSchema);
      const compVar = cb.nextVar('lc');
      lines.push(`const ${compVar} = ${holderRef}.c || (${holderRef}.c = ${compileRef}(${holderRef}.get()));`);
      if (pureMode) {
        lines.push(`if (!${compVar}.is(${inExpr})) ${failStmt}`);
      } else {
        const failRef = cb.addExt('FAIL', FAIL);
        lines.push(`const ${outVar} = ${compVar}.fastParse(${inExpr});`);
        lines.push(`if (${outVar} === ${failRef}) ${failStmt}`);
      }
      return;
    }
  }
}

/**
 * Detailed slow-path issue collector. Only executed when validation FAILS,
 * so zero overhead on valid inputs while reporting full Standard Schema v1 issues.
 */
function collectIssuesInto(
  def: SchemaDef,
  val: unknown,
  path: PropertyKey[],
  issues: SchemaIssue[],
): unknown {
  const push = (message: string) => {
    issues.push(path.length > 0 ? { message, path: [...path] } : { message });
  };

  switch (def.kind) {
    case 'any':
    case 'unknown':
      return val;
    case 'never':
      push('Expected never');
      return val;
    case 'null':
      if (val !== null) push(`Expected null, received ${describeType(val)}`);
      return null;
    case 'undefined':
      if (val !== undefined) push(`Expected undefined, received ${describeType(val)}`);
      return undefined;
    case 'literal':
      if (val !== def.value) {
        push(`Expected literal ${JSON.stringify(def.value)}, received ${JSON.stringify(val)}`);
      }
      return val;
    case 'enum':
      if (typeof val !== 'string' || !def.values.includes(val)) {
        push(`Expected one of ${def.values.map((v) => JSON.stringify(v)).join(' | ')}`);
      }
      return val;
    case 'boolean': {
      if (typeof val === 'boolean') return val;
      if (def.coerce) {
        if (val === 'true' || val === '1' || val === 1) return true;
        if (val === 'false' || val === '0' || val === 0 || val === '') return false;
      }
      push(`Expected boolean, received ${describeType(val)}`);
      return val;
    }
    case 'bigint': {
      if (typeof val === 'bigint') return val;
      if (def.coerce) {
        if (typeof val === 'number' && Number.isInteger(val)) return BigInt(val);
        if (typeof val === 'string' && val.length > 0) {
          try {
            return BigInt(val);
          } catch {
            // fall through
          }
        }
      }
      push(`Expected bigint, received ${describeType(val)}`);
      return val;
    }
    case 'string': {
      let s: string;
      if (typeof val === 'string') {
        s = val;
      } else if (
        def.coerce &&
        (typeof val === 'number' || typeof val === 'boolean' || typeof val === 'bigint')
      ) {
        s = String(val);
      } else {
        push(`Expected string, received ${describeType(val)}`);
        return val;
      }
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'trim':
            s = s.trim();
            break;
          case 'toLowerCase':
            s = s.toLowerCase();
            break;
          case 'toUpperCase':
            s = s.toUpperCase();
            break;
          case 'min':
            if (s.length < (chk.value as number)) {
              push(chk.message ?? `String must contain at least ${chk.value} character(s)`);
            }
            break;
          case 'max':
            if (s.length > (chk.value as number)) {
              push(chk.message ?? `String must contain at most ${chk.value} character(s)`);
            }
            break;
          case 'length':
            if (s.length !== (chk.value as number)) {
              push(chk.message ?? `String must contain exactly ${chk.value} character(s)`);
            }
            break;
          case 'email':
            if (!EMAIL_RE.test(s)) push(chk.message ?? 'Invalid email address');
            break;
          case 'uuid':
            if (!UUID_RE.test(s)) push(chk.message ?? 'Invalid UUID');
            break;
          case 'url':
            if (!isValidUrl(s)) push(chk.message ?? 'Invalid URL');
            break;
          case 'regex': {
            const re = chk.value as RegExp;
            const safeRe =
              re.global || re.sticky ? new RegExp(re.source, re.flags.replace(/[gy]/g, '')) : re;
            if (!safeRe.test(s)) push(chk.message ?? 'Invalid format');
            break;
          }
          case 'startsWith':
            if (!s.startsWith(chk.value as string)) {
              push(chk.message ?? `String must start with "${chk.value}"`);
            }
            break;
          case 'endsWith':
            if (!s.endsWith(chk.value as string)) {
              push(chk.message ?? `String must end with "${chk.value}"`);
            }
            break;
          case 'includes':
            if (!s.includes(chk.value as string)) {
              push(chk.message ?? `String must include "${chk.value}"`);
            }
            break;
        }
      }
      return s;
    }
    case 'number': {
      let n: number;
      if (typeof val === 'number') {
        n = val;
      } else if (def.coerce && typeof val === 'string' && val.length > 0) {
        n = Number(val);
      } else {
        push(`Expected number, received ${describeType(val)}`);
        return val;
      }
      if (Number.isNaN(n)) {
        push('Expected number, received NaN');
        return n;
      }
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'min':
            if (n < (chk.value as number)) {
              push(chk.message ?? `Number must be greater than or equal to ${chk.value}`);
            }
            break;
          case 'max':
            if (n > (chk.value as number)) {
              push(chk.message ?? `Number must be less than or equal to ${chk.value}`);
            }
            break;
          case 'gt':
            if (n <= (chk.value as number)) {
              push(chk.message ?? `Number must be greater than ${chk.value}`);
            }
            break;
          case 'lt':
            if (n >= (chk.value as number)) {
              push(chk.message ?? `Number must be less than ${chk.value}`);
            }
            break;
          case 'int':
            if (!Number.isInteger(n)) push(chk.message ?? 'Expected integer');
            break;
          case 'finite':
            if (!Number.isFinite(n)) push(chk.message ?? 'Expected finite number');
            break;
          case 'multipleOf':
            if (n % (chk.value as number) !== 0) {
              push(chk.message ?? `Number must be a multiple of ${chk.value}`);
            }
            break;
        }
      }
      return n;
    }
    case 'date': {
      let d: Date;
      if (val instanceof Date) {
        d = val;
      } else if (def.coerce && (typeof val === 'string' || typeof val === 'number')) {
        d = new Date(val);
      } else {
        push(`Expected Date, received ${describeType(val)}`);
        return val;
      }
      if (Number.isNaN(d.getTime())) {
        push('Invalid date');
        return d;
      }
      for (const chk of def.checks) {
        if (chk.kind === 'min' && d.getTime() < chk.value) {
          push(chk.message ?? `Date must be after ${new Date(chk.value).toISOString()}`);
        } else if (chk.kind === 'max' && d.getTime() > chk.value) {
          push(chk.message ?? `Date must be before ${new Date(chk.value).toISOString()}`);
        }
      }
      return d;
    }
    case 'binary': {
      if (!(val instanceof Uint8Array)) {
        push(`Expected binary (Uint8Array), received ${describeType(val)}`);
        return val;
      }
      for (const chk of def.checks) {
        if (chk.kind === 'minBytes' && val.byteLength < chk.value) {
          push(chk.message ?? `Binary payload must be at least ${chk.value} byte(s)`);
        } else if (chk.kind === 'maxBytes' && val.byteLength > chk.value) {
          push(chk.message ?? `Binary payload must be at most ${chk.value} byte(s)`);
        } else if (chk.kind === 'exactBytes' && val.byteLength !== chk.value) {
          push(chk.message ?? `Binary payload must be exactly ${chk.value} byte(s)`);
        }
      }
      return val;
    }
    case 'file': {
      if (!isUploadedFile(val)) {
        push(`Expected uploaded file, received ${describeType(val)}`);
        return val;
      }
      for (const chk of def.checks) {
        if (chk.kind === 'minSize' && val.size < (chk.value as number)) {
          push(chk.message ?? `File must be at least ${chk.value} byte(s)`);
        } else if (chk.kind === 'maxSize' && val.size > (chk.value as number)) {
          push(chk.message ?? `File must be at most ${chk.value} byte(s)`);
        } else if (
          chk.kind === 'mime' &&
          !matchesMime(val.contentType, chk.value as readonly string[])
        ) {
          push(
            chk.message ??
              `Invalid file type "${val.contentType}". Allowed: ${(chk.value as readonly string[]).join(', ')}`,
          );
        }
      }
      return val;
    }
    case 'optional':
      if (val === undefined) return undefined;
      return collectIssuesInto(def.inner._def, val, path, issues);
    case 'nullable':
      if (val === null) return null;
      return collectIssuesInto(def.inner._def, val, path, issues);
    case 'default':
      if (val === undefined) {
        return typeof def.defaultValue === 'function'
          ? (def.defaultValue as () => unknown)()
          : def.defaultValue;
      }
      return collectIssuesInto(def.inner._def, val, path, issues);
    case 'transform': {
      const before = issues.length;
      const inner = collectIssuesInto(def.inner._def, val, path, issues);
      if (issues.length === before) return def.fn(inner);
      return inner;
    }
    case 'refine': {
      const before = issues.length;
      const inner = collectIssuesInto(def.inner._def, val, path, issues);
      if (issues.length === before && !def.fn(inner)) {
        push(def.message);
      }
      return inner;
    }
    case 'object': {
      if (typeof val !== 'object' || val === null || Array.isArray(val)) {
        push(`Expected object, received ${describeType(val)}`);
        return val;
      }
      const record = val as Record<string, unknown>;
      for (const [key, fieldSchema] of Object.entries(def.shape)) {
        path.push(key);
        collectIssuesInto(fieldSchema._def, record[key], path, issues);
        path.pop();
      }
      if (def.unknownKeys === 'strict') {
        const extraKeys: string[] = [];
        for (const key in record) {
          if (!(key in def.shape)) extraKeys.push(key);
        }
        if (extraKeys.length > 0) {
          push(`Unrecognized key(s) in object: ${extraKeys.map((k) => JSON.stringify(k)).join(', ')}`);
        }
      }
      return val;
    }
    case 'array': {
      if (!Array.isArray(val)) {
        push(`Expected array, received ${describeType(val)}`);
        return val;
      }
      for (const chk of def.checks) {
        if (chk.kind === 'min' && val.length < chk.value) {
          push(chk.message ?? `Array must contain at least ${chk.value} element(s)`);
        } else if (chk.kind === 'max' && val.length > chk.value) {
          push(chk.message ?? `Array must contain at most ${chk.value} element(s)`);
        } else if (chk.kind === 'length' && val.length !== chk.value) {
          push(chk.message ?? `Array must contain exactly ${chk.value} element(s)`);
        }
      }
      for (let i = 0; i < val.length; i++) {
        path.push(i);
        collectIssuesInto(def.item._def, val[i], path, issues);
        path.pop();
      }
      return val;
    }
    case 'tuple': {
      if (!Array.isArray(val)) {
        push(`Expected tuple of length ${def.items.length}, received ${describeType(val)}`);
        return val;
      }
      if (val.length !== def.items.length) {
        push(`Expected tuple of length ${def.items.length}, received length ${val.length}`);
      }
      const len = Math.min(val.length, def.items.length);
      for (let i = 0; i < len; i++) {
        path.push(i);
        collectIssuesInto(def.items[i]!._def, val[i], path, issues);
        path.pop();
      }
      return val;
    }
    case 'record': {
      if (typeof val !== 'object' || val === null || Array.isArray(val)) {
        push(`Expected object record, received ${describeType(val)}`);
        return val;
      }
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        path.push(k);
        collectIssuesInto(def.key._def, k, path, issues);
        collectIssuesInto(def.value._def, v, path, issues);
        path.pop();
      }
      return val;
    }
    case 'discriminatedUnion': {
      if (typeof val !== 'object' || val === null || Array.isArray(val)) {
        push(`Expected object, received ${describeType(val)}`);
        return val;
      }
      const discVal = (val as Record<string, unknown>)[def.discriminator];
      const matched = def.map.get(discVal as string | number | boolean);
      if (!matched) {
        path.push(def.discriminator);
        push(
          `Invalid discriminator value. Expected ${[...def.map.keys()].map((k) => JSON.stringify(k)).join(' | ')}`,
        );
        path.pop();
        return val;
      }
      return collectIssuesInto(matched._def, val, path, issues);
    }
    case 'union': {
      for (const opt of def.options) {
        const subIssues: SchemaIssue[] = [];
        collectIssuesInto(opt._def, val, path, subIssues);
        if (subIssues.length === 0) return val;
      }
      push('Value did not match any union variant');
      return val;
    }
    case 'intersection': {
      collectIssuesInto(def.left._def, val, path, issues);
      collectIssuesInto(def.right._def, val, path, issues);
      return val;
    }
    case 'pipe': {
      const before = issues.length;
      const mid = collectIssuesInto(def.from._def, val, path, issues);
      if (issues.length === before) {
        return collectIssuesInto(def.to._def, mid, path, issues);
      }
      return mid;
    }
    case 'lazy': {
      return collectIssuesInto(def.getter()._def, val, path, issues);
    }
  }
}

function describeType(val: unknown): string {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  if (val instanceof Date) return 'Date';
  return typeof val;
}

/**
 * Emits JIT-compiled issue collection code with pre-baked static path arrays
 * so invalid inputs also avoid Object.entries() and path copying overhead.
 */
function emitCollectExpr(
  cb: CodeBuilder,
  def: SchemaDef,
  valExpr: string,
  staticPath: readonly PropertyKey[],
  dynPathExpr: string | null,
  lines: string[],
): void {
  const descRef = cb.addExt('desc', describeType);

  const pushIssue = (msgExpr: string): string => {
    if (dynPathExpr) {
      return `issues.push({ message: ${msgExpr}, path: ${dynPathExpr}.slice() });`;
    }
    if (staticPath.length === 0) {
      return `issues.push({ message: ${msgExpr} });`;
    }
    const pathRef = cb.addExt('p', Object.freeze([...staticPath]));
    return `issues.push({ message: ${msgExpr}, path: ${pathRef} });`;
  };

  switch (def.kind) {
    case 'any':
    case 'unknown':
      return;
    case 'never':
      lines.push(pushIssue('"Expected never"'));
      return;
    case 'null':
      lines.push(`if (${valExpr} !== null) ${pushIssue(`"Expected null, received " + ${descRef}(${valExpr})`)}`);
      return;
    case 'undefined':
      lines.push(`if (${valExpr} !== undefined) ${pushIssue(`"Expected undefined, received " + ${descRef}(${valExpr})`)}`);
      return;
    case 'literal': {
      const lit = JSON.stringify(def.value);
      lines.push(
        `if (${valExpr} !== ${lit}) ${pushIssue(`${JSON.stringify(`Expected literal ${lit}, received `)} + JSON.stringify(${valExpr})`)}`,
      );
      return;
    }
    case 'enum': {
      const msg = JSON.stringify(`Expected one of ${def.values.map((v) => JSON.stringify(v)).join(' | ')}`);
      if (def.values.length <= 8) {
        const cond = def.values.map((v) => `${valExpr} !== ${JSON.stringify(v)}`).join(' && ');
        lines.push(`if (${cond}) ${pushIssue(msg)}`);
      } else {
        const setRef = cb.addExt('eset', new Set(def.values));
        lines.push(`if (typeof ${valExpr} !== "string" || !${setRef}.has(${valExpr})) ${pushIssue(msg)}`);
      }
      return;
    }
    case 'boolean': {
      if (def.coerce) {
        lines.push(
          `if (typeof ${valExpr} !== "boolean" && ${valExpr} !== "true" && ${valExpr} !== "1" && ${valExpr} !== 1 && ${valExpr} !== "false" && ${valExpr} !== "0" && ${valExpr} !== 0 && ${valExpr} !== "") ${pushIssue(`"Expected boolean, received " + ${descRef}(${valExpr})`)}`,
        );
      } else {
        lines.push(
          `if (typeof ${valExpr} !== "boolean") ${pushIssue(`"Expected boolean, received " + ${descRef}(${valExpr})`)}`,
        );
      }
      return;
    }
    case 'string': {
      const sv = cb.nextVar('cs');
      lines.push(`let ${sv};`);
      if (def.coerce) {
        lines.push(
          `if (typeof ${valExpr} === "string") ${sv} = ${valExpr}; else if (typeof ${valExpr} === "number" || typeof ${valExpr} === "boolean" || typeof ${valExpr} === "bigint") ${sv} = String(${valExpr}); else { ${pushIssue(`"Expected string, received " + ${descRef}(${valExpr})`)} }`,
        );
      } else {
        lines.push(
          `if (typeof ${valExpr} === "string") ${sv} = ${valExpr}; else { ${pushIssue(`"Expected string, received " + ${descRef}(${valExpr})`)} }`,
        );
      }
      if (def.checks.length > 0) {
        lines.push(`if (${sv} !== undefined) {`);
        for (const chk of def.checks) {
          switch (chk.kind) {
            case 'trim':
              lines.push(`${sv} = ${sv}.trim();`);
              break;
            case 'toLowerCase':
              lines.push(`${sv} = ${sv}.toLowerCase();`);
              break;
            case 'toUpperCase':
              lines.push(`${sv} = ${sv}.toUpperCase();`);
              break;
            case 'min':
              lines.push(
                `if (${sv}.length < ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `String must contain at least ${chk.value} character(s)`))}`,
              );
              break;
            case 'max':
              lines.push(
                `if (${sv}.length > ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `String must contain at most ${chk.value} character(s)`))}`,
              );
              break;
            case 'length':
              lines.push(
                `if (${sv}.length !== ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `String must contain exactly ${chk.value} character(s)`))}`,
              );
              break;
            case 'email': {
              const reRef = cb.addExt('re', EMAIL_RE);
              lines.push(
                `if (!${reRef}.test(${sv})) ${pushIssue(JSON.stringify(chk.message ?? 'Invalid email address'))}`,
              );
              break;
            }
            case 'uuid': {
              const reRef = cb.addExt('re', UUID_RE);
              lines.push(
                `if (!${reRef}.test(${sv})) ${pushIssue(JSON.stringify(chk.message ?? 'Invalid UUID'))}`,
              );
              break;
            }
            case 'url': {
              const fnRef = cb.addExt('fn', isValidUrl);
              lines.push(
                `if (!${fnRef}(${sv})) ${pushIssue(JSON.stringify(chk.message ?? 'Invalid URL'))}`,
              );
              break;
            }
            case 'regex': {
              const re = chk.value as RegExp;
              const safeRe =
                re.global || re.sticky ? new RegExp(re.source, re.flags.replace(/[gy]/g, '')) : re;
              const reRef = cb.addExt('re', safeRe);
              lines.push(
                `if (!${reRef}.test(${sv})) ${pushIssue(JSON.stringify(chk.message ?? 'Invalid format'))}`,
              );
              break;
            }
            case 'startsWith':
              lines.push(
                `if (!${sv}.startsWith(${JSON.stringify(chk.value as string)})) ${pushIssue(JSON.stringify(chk.message ?? `String must start with "${chk.value}"`))}`,
              );
              break;
            case 'endsWith':
              lines.push(
                `if (!${sv}.endsWith(${JSON.stringify(chk.value as string)})) ${pushIssue(JSON.stringify(chk.message ?? `String must end with "${chk.value}"`))}`,
              );
              break;
            case 'includes':
              lines.push(
                `if (!${sv}.includes(${JSON.stringify(chk.value as string)})) ${pushIssue(JSON.stringify(chk.message ?? `String must include "${chk.value}"`))}`,
              );
              break;
          }
        }
        lines.push(`}`);
      }
      return;
    }
    case 'number': {
      const nv = cb.nextVar('cn');
      lines.push(`let ${nv};`);
      if (def.coerce) {
        lines.push(
          `if (typeof ${valExpr} === "number") ${nv} = ${valExpr}; else if (typeof ${valExpr} === "string" && ${valExpr}.length > 0) ${nv} = Number(${valExpr}); else { ${pushIssue(`"Expected number, received " + ${descRef}(${valExpr})`)} }`,
        );
      } else {
        lines.push(
          `if (typeof ${valExpr} === "number") ${nv} = ${valExpr}; else { ${pushIssue(`"Expected number, received " + ${descRef}(${valExpr})`)} }`,
        );
      }
      lines.push(`if (${nv} !== undefined) {`);
      lines.push(`if (${nv} !== ${nv}) { ${pushIssue('"Expected number, received NaN"')} } else {`);
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'min':
            lines.push(
              `if (${nv} < ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `Number must be greater than or equal to ${chk.value}`))}`,
            );
            break;
          case 'max':
            lines.push(
              `if (${nv} > ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `Number must be less than or equal to ${chk.value}`))}`,
            );
            break;
          case 'gt':
            lines.push(
              `if (${nv} <= ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `Number must be greater than ${chk.value}`))}`,
            );
            break;
          case 'lt':
            lines.push(
              `if (${nv} >= ${chk.value as number}) ${pushIssue(JSON.stringify(chk.message ?? `Number must be less than ${chk.value}`))}`,
            );
            break;
          case 'int':
            lines.push(
              `if (!Number.isInteger(${nv})) ${pushIssue(JSON.stringify(chk.message ?? 'Expected integer'))}`,
            );
            break;
          case 'finite':
            lines.push(
              `if (!Number.isFinite(${nv})) ${pushIssue(JSON.stringify(chk.message ?? 'Expected finite number'))}`,
            );
            break;
          case 'multipleOf':
            lines.push(
              `if (${nv} % ${chk.value as number} !== 0) ${pushIssue(JSON.stringify(chk.message ?? `Number must be a multiple of ${chk.value}`))}`,
            );
            break;
        }
      }
      lines.push(`} }`);
      return;
    }
    case 'optional': {
      lines.push(`if (${valExpr} !== undefined) {`);
      emitCollectExpr(cb, def.inner._def, valExpr, staticPath, dynPathExpr, lines);
      lines.push(`}`);
      return;
    }
    case 'nullable': {
      lines.push(`if (${valExpr} !== null) {`);
      emitCollectExpr(cb, def.inner._def, valExpr, staticPath, dynPathExpr, lines);
      lines.push(`}`);
      return;
    }
    case 'default': {
      lines.push(`if (${valExpr} !== undefined) {`);
      emitCollectExpr(cb, def.inner._def, valExpr, staticPath, dynPathExpr, lines);
      lines.push(`}`);
      return;
    }
    case 'object': {
      lines.push(
        `if (typeof ${valExpr} !== "object" || ${valExpr} === null || Array.isArray(${valExpr})) { ${pushIssue(`"Expected object, received " + ${descRef}(${valExpr})`)} } else {`,
      );
      for (const [key, fieldSchema] of Object.entries(def.shape)) {
        const fv = cb.nextVar('cf');
        lines.push(`const ${fv} = ${safePropAccess(valExpr, key)};`);
        if (dynPathExpr) {
          lines.push(`${dynPathExpr}.push(${JSON.stringify(key)});`);
          emitCollectExpr(cb, fieldSchema._def, fv, staticPath, dynPathExpr, lines);
          lines.push(`${dynPathExpr}.pop();`);
        } else {
          emitCollectExpr(cb, fieldSchema._def, fv, [...staticPath, key], null, lines);
        }
      }
      if (def.unknownKeys === 'strict') {
        const shapeKeysRef = cb.addExt('sk', new Set(Object.keys(def.shape)));
        const extraVar = cb.nextVar('ex');
        const kVar = cb.nextVar('ck');
        lines.push(`let ${extraVar} = null;`);
        lines.push(
          `for (const ${kVar} in ${valExpr}) { if (!${shapeKeysRef}.has(${kVar})) { if (${extraVar} === null) ${extraVar} = []; ${extraVar}.push(JSON.stringify(${kVar})); } }`,
        );
        lines.push(
          `if (${extraVar} !== null) ${pushIssue(`"Unrecognized key(s) in object: " + ${extraVar}.join(", ")`)}`,
        );
      }
      lines.push(`}`);
      return;
    }
    case 'array': {
      lines.push(
        `if (!Array.isArray(${valExpr})) { ${pushIssue(`"Expected array, received " + ${descRef}(${valExpr})`)} } else {`,
      );
      const lenVar = cb.nextVar('cl');
      lines.push(`const ${lenVar} = ${valExpr}.length;`);
      for (const chk of def.checks) {
        if (chk.kind === 'min') {
          lines.push(
            `if (${lenVar} < ${chk.value}) ${pushIssue(JSON.stringify(chk.message ?? `Array must contain at least ${chk.value} element(s)`))}`,
          );
        } else if (chk.kind === 'max') {
          lines.push(
            `if (${lenVar} > ${chk.value}) ${pushIssue(JSON.stringify(chk.message ?? `Array must contain at most ${chk.value} element(s)`))}`,
          );
        } else if (chk.kind === 'length') {
          lines.push(
            `if (${lenVar} !== ${chk.value}) ${pushIssue(JSON.stringify(chk.message ?? `Array must contain exactly ${chk.value} element(s)`))}`,
          );
        }
      }
      const idxVar = cb.nextVar('ci');
      const elVar = cb.nextVar('ce');
      const nextDyn = dynPathExpr ?? cb.nextVar('dp');
      if (!dynPathExpr) {
        lines.push(`const ${nextDyn} = ${JSON.stringify([...staticPath])};`);
      }
      lines.push(`for (let ${idxVar} = 0; ${idxVar} < ${lenVar}; ${idxVar}++) {`);
      lines.push(`const ${elVar} = ${valExpr}[${idxVar}];`);
      lines.push(`${nextDyn}.push(${idxVar});`);
      emitCollectExpr(cb, def.item._def, elVar, staticPath, nextDyn, lines);
      lines.push(`${nextDyn}.pop();`);
      lines.push(`}`);
      lines.push(`}`);
      return;
    }
    default: {
      // Fallback to general interpreter for rarer combinators (bigint, date, tuple, record, union, transform, refine, intersection)
      const defRef = cb.addExt('def', def);
      const fnRef = cb.addExt('ciFn', collectIssuesInto);
      if (dynPathExpr) {
        lines.push(`${fnRef}(${defRef}, ${valExpr}, ${dynPathExpr}, issues);`);
      } else {
        lines.push(`${fnRef}(${defRef}, ${valExpr}, ${JSON.stringify([...staticPath])}, issues);`);
      }
      return;
    }
  }
}

function compileCollector(def: SchemaDef): (v: unknown) => SchemaIssue[] {
  const cb = new CodeBuilder();
  const lines: string[] = ['const issues = [];'];
  emitCollectExpr(cb, def, 'v', [], null, lines);
  lines.push('if (issues.length === 0) issues.push({ message: "Validation failed" });');
  lines.push('return issues;');
  return cb.build<(v: unknown) => SchemaIssue[]>(['v'], lines.join('\n'));
}

/**
 * JIT compiler for fast JSON serialization (`stringify`), inspired by fast-json-stringify.
 */
function emitStringifyExpr(
  cb: CodeBuilder,
  def: SchemaDef,
  valExpr: string,
): string {
  const escRef = cb.addExt('esc', escStr);
  switch (def.kind) {
    case 'string':
    case 'enum':
      return `${escRef}(${valExpr})`;
    case 'number':
      return `(Number.isFinite(${valExpr}) ? "" + ${valExpr} : "null")`;
    case 'boolean':
      return `(${valExpr} ? "true" : "false")`;
    case 'null':
      return `"null"`;
    case 'literal':
      return JSON.stringify(JSON.stringify(def.value));
    case 'date':
      return `('"' + ${valExpr}.toISOString() + '"')`;
    case 'optional':
      return `(${valExpr} === undefined ? undefined : ${emitStringifyExpr(cb, def.inner._def, valExpr)})`;
    case 'nullable':
      return `(${valExpr} === null ? "null" : ${emitStringifyExpr(cb, def.inner._def, valExpr)})`;
    case 'default':
    case 'refine':
      return emitStringifyExpr(cb, def.inner._def, valExpr);
    case 'object': {
      const entries = Object.entries(def.shape);
      if (def.unknownKeys === 'passthrough') {
        return `JSON.stringify(${valExpr})`;
      }
      const required: Array<[string, SchemaLike]> = [];
      const optional: Array<[string, SchemaLike]> = [];
      for (const entry of entries) {
        if (entry[1]._def.kind === 'optional') optional.push(entry);
        else required.push(entry);
      }

      if (optional.length === 0) {
        if (required.length === 0) return `"{}"`;
        const parts: string[] = [];
        for (let i = 0; i < required.length; i++) {
          const [key, fieldSchema] = required[i]!;
          const prefix = i === 0 ? `{${JSON.stringify(key)}:` : `,${JSON.stringify(key)}:`;
          const fieldExpr = emitStringifyExpr(
            cb,
            fieldSchema._def,
            safePropAccess(valExpr, key),
          );
          parts.push(`${JSON.stringify(prefix)} + ${fieldExpr}`);
        }
        return `(${parts.join(' + ')} + "}")`;
      }

      // Has optional fields: use an IIFE or inline string accumulator
      const helperFn = compileObjectStringifier(def.shape);
      const fnRef = cb.addExt('sObj', helperFn);
      return `${fnRef}(${valExpr})`;
    }
    case 'array': {
      const itemFn = compileStringify(def.item._def);
      const fnRef = cb.addExt('sArr', itemFn);
      return `((a) => { const l = a.length; if (l === 0) return "[]"; let r = "[" + ${fnRef}(a[0]); for (let i = 1; i < l; i++) r += "," + ${fnRef}(a[i]); return r + "]"; })(${valExpr})`;
    }
    case 'pipe':
      return emitStringifyExpr(cb, def.to._def, valExpr);
    case 'lazy': {
      const holder = {
        fn: undefined as ((v: any) => string) | undefined,
        get: def.getter,
      };
      const holderRef = cb.addExt('slz', holder);
      const compileRef = cb.addExt('scmp', compileSchema);
      return `((${holderRef}.fn || (${holderRef}.fn = ${compileRef}(${holderRef}.get()).stringify))(${valExpr}))`;
    }
    default:
      return `JSON.stringify(${valExpr})`;
  }
}

function compileObjectStringifier(shape: Record<string, SchemaLike>): (v: any) => string {
  const cb = new CodeBuilder();
  const lines: string[] = [];
  const entries = Object.entries(shape);
  const required = entries.filter(([, s]) => s._def.kind !== 'optional');
  const optional = entries.filter(([, s]) => s._def.kind === 'optional');

  if (required.length > 0) {
    const parts: string[] = [];
    for (let i = 0; i < required.length; i++) {
      const [key, fieldSchema] = required[i]!;
      const prefix = i === 0 ? `{${JSON.stringify(key)}:` : `,${JSON.stringify(key)}:`;
      const expr = emitStringifyExpr(cb, fieldSchema._def, safePropAccess('v', key));
      parts.push(`${JSON.stringify(prefix)} + ${expr}`);
    }
    lines.push(`let s = ${parts.join(' + ')};`);
    for (const [key, fieldSchema] of optional) {
      const fv = cb.nextVar('ov');
      lines.push(`const ${fv} = ${safePropAccess('v', key)};`);
      const innerDef =
        fieldSchema._def.kind === 'optional' ? fieldSchema._def.inner._def : fieldSchema._def;
      const expr = emitStringifyExpr(cb, innerDef, fv);
      lines.push(`if (${fv} !== undefined) s += ${JSON.stringify(`,${JSON.stringify(key)}:`)} + ${expr};`);
    }
    lines.push(`return s + "}";`);
  } else {
    lines.push(`let s = "{";`);
    lines.push(`let first = true;`);
    for (const [key, fieldSchema] of optional) {
      const fv = cb.nextVar('ov');
      lines.push(`const ${fv} = ${safePropAccess('v', key)};`);
      const innerDef =
        fieldSchema._def.kind === 'optional' ? fieldSchema._def.inner._def : fieldSchema._def;
      const expr = emitStringifyExpr(cb, innerDef, fv);
      lines.push(
        `if (${fv} !== undefined) { s += (first ? "" : ",") + ${JSON.stringify(`${JSON.stringify(key)}:`)} + ${expr}; first = false; }`,
      );
    }
    lines.push(`return s + "}";`);
  }

  return cb.build<(v: any) => string>(['v'], lines.join('\n'));
}

function compileStringify(def: SchemaDef): (v: any) => string {
  const cb = new CodeBuilder();
  const expr = emitStringifyExpr(cb, def, 'v');
  return cb.build<(v: any) => string>(['v'], `return ${expr};`);
}

const compiledCache = new WeakMap<SchemaLike, CompiledSchema<any>>();

export function compileSchema<Output>(schema: SchemaLike<Output>): CompiledSchema<Output> {
  const cached = compiledCache.get(schema);
  if (cached) return cached;

  const def = schema._def;
  const pure = isPurePassthrough(def);

  const collect = compileCollector(def);

  let isFn: (v: unknown) => v is Output;
  let fastParse: (v: unknown) => Output | typeof FAIL;
  let parse: (v: unknown) => Output;
  let validate: (v: unknown) => StandardSchemaV1.Result<Output>;

  if (pure) {
    const cbIs = new CodeBuilder();
    const isLines: string[] = [];
    emitFastExpr(cbIs, def, 'v', 'out', 'return false;', isLines, true);
    isLines.push('return true;');
    isFn = cbIs.build<(v: unknown) => v is Output>(['v'], isLines.join('\n'));
    fastParse = (v: unknown) => (isFn(v) ? (v as Output) : FAIL);

    // Direct zero-wrapper JIT parse & Standard Schema validate (eliminates inner call frames)
    const cbParse = new CodeBuilder();
    const errCtorRef = cbParse.addExt('Err', SchemaError);
    const colRefP = cbParse.addExt('col', collect);
    const parseLines: string[] = [];
    emitFastExpr(cbParse, def, 'v', 'out', `throw new ${errCtorRef}(${colRefP}(v));`, parseLines, true);
    parseLines.push('return v;');
    parse = cbParse.build<(v: unknown) => Output>(['v'], parseLines.join('\n'));

    const cbVal = new CodeBuilder();
    const colRefV = cbVal.addExt('col', collect);
    const valLines: string[] = [];
    emitFastExpr(cbVal, def, 'v', 'out', `return { issues: ${colRefV}(v) };`, valLines, true);
    valLines.push('return { value: v };');
    validate = cbVal.build<(v: unknown) => StandardSchemaV1.Result<Output>>(['v'], valLines.join('\n'));
  } else {
    const cb = new CodeBuilder();
    const failRef = cb.addExt('FAIL', FAIL);
    const lines: string[] = [];
    emitFastExpr(cb, def, 'v', 'out', `return ${failRef};`, lines, false);
    lines.push('return out;');
    fastParse = cb.build<(v: unknown) => Output | typeof FAIL>(['v'], lines.join('\n'));
    isFn = ((v: unknown) => fastParse(v) !== FAIL) as (v: unknown) => v is Output;

    const cbParse = new CodeBuilder();
    const errCtorRef = cbParse.addExt('Err', SchemaError);
    const colRefP = cbParse.addExt('col', collect);
    const parseLines: string[] = [];
    emitFastExpr(cbParse, def, 'v', 'out', `throw new ${errCtorRef}(${colRefP}(v));`, parseLines, false);
    parseLines.push('return out;');
    parse = cbParse.build<(v: unknown) => Output>(['v'], parseLines.join('\n'));

    const cbVal = new CodeBuilder();
    const colRefV = cbVal.addExt('col', collect);
    const valLines: string[] = [];
    emitFastExpr(cbVal, def, 'v', 'out', `return { issues: ${colRefV}(v) };`, valLines, false);
    valLines.push('return { value: out };');
    validate = cbVal.build<(v: unknown) => StandardSchemaV1.Result<Output>>(['v'], valLines.join('\n'));
  }

  const stringify = compileStringify(def);

  const compiled: CompiledSchema<Output> = {
    is: isFn,
    parse,
    validate,
    collect,
    stringify,
    fastParse,
  };

  compiledCache.set(schema, compiled);
  return compiled;
}

/**
 * Exports a declarative IR for Rust native pre-validation.
 * Returns null if the schema uses JS-only features (transform, refine, default, custom url/date/bigint).
 */
export function defToNativeIR(def: SchemaDef): NativeSchemaIR | null {
  switch (def.kind) {
    case 'string': {
      const ir: Extract<NativeSchemaIR, { t: 'string' }> = { t: 'string' };
      if (def.coerce) ir.coerce = true;
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'min':
            ir.min = chk.value as number;
            break;
          case 'max':
            ir.max = chk.value as number;
            break;
          case 'length':
            ir.len = chk.value as number;
            break;
          case 'email':
            ir.email = true;
            break;
          case 'uuid':
            ir.uuid = true;
            break;
          case 'startsWith':
            ir.startsWith = chk.value as string;
            break;
          case 'endsWith':
            ir.endsWith = chk.value as string;
            break;
          case 'regex':
            ir.pattern = (chk.value as RegExp).source;
            break;
          default:
            // trim / toLowerCase / toUpperCase / url / includes -> JS handles
            return null;
        }
      }
      return ir;
    }
    case 'number': {
      const ir: Extract<NativeSchemaIR, { t: 'number' }> = { t: 'number' };
      if (def.coerce) ir.coerce = true;
      for (const chk of def.checks) {
        switch (chk.kind) {
          case 'min':
            ir.min = chk.value as number;
            break;
          case 'max':
            ir.max = chk.value as number;
            break;
          case 'gt':
            ir.gt = chk.value as number;
            break;
          case 'lt':
            ir.lt = chk.value as number;
            break;
          case 'int':
            ir.int = true;
            break;
          case 'finite':
            break; // JSON numbers are always finite
          default:
            return null;
        }
      }
      return ir;
    }
    case 'boolean':
      return def.coerce ? { t: 'boolean', coerce: true } : { t: 'boolean' };
    case 'null':
      return { t: 'null' };
    case 'any':
    case 'unknown':
      return { t: 'any' };
    case 'literal':
      return { t: 'literal', v: def.value };
    case 'enum':
      return { t: 'enum', values: [...def.values] };
    case 'optional': {
      const inner = defToNativeIR(def.inner._def);
      return inner ? { t: 'optional', inner } : null;
    }
    case 'nullable': {
      const inner = defToNativeIR(def.inner._def);
      return inner ? { t: 'nullable', inner } : null;
    }
    case 'object': {
      const fields: Array<{ k: string; s: NativeSchemaIR; opt: boolean }> = [];
      for (const [k, fieldSchema] of Object.entries(def.shape)) {
        const isOpt = fieldSchema._def.kind === 'optional';
        const innerDef = isOpt ? fieldSchema._def.inner._def : fieldSchema._def;
        const innerIR = defToNativeIR(innerDef);
        if (!innerIR) return null;
        fields.push({ k, s: innerIR, opt: isOpt });
      }
      return { t: 'object', fields, mode: def.unknownKeys };
    }
    case 'array': {
      const item = defToNativeIR(def.item._def);
      if (!item) return null;
      const ir: Extract<NativeSchemaIR, { t: 'array' }> = { t: 'array', item };
      for (const chk of def.checks) {
        if (chk.kind === 'min') ir.min = chk.value;
        else if (chk.kind === 'max') ir.max = chk.value;
        else if (chk.kind === 'length') ir.len = chk.value;
      }
      return ir;
    }
    case 'union': {
      const options: NativeSchemaIR[] = [];
      for (const opt of def.options) {
        const o = defToNativeIR(opt._def);
        if (!o) return null;
        options.push(o);
      }
      return { t: 'union', options };
    }
    default:
      return null;
  }
}
