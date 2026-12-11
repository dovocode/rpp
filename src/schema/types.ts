import type { StandardSchemaV1 } from '@standard-schema/spec';

export type Prettify<T> = { [K in keyof T]: T[K] } & {};

export const BRAND: unique symbol = Symbol('rpp.schema.brand');

export type Branded<T, B extends string | symbol> = T & { readonly [BRAND]: B };

export interface SchemaIssue extends StandardSchemaV1.Issue {
  readonly message: string;
  readonly path?: ReadonlyArray<PropertyKey>;
}

export class SchemaError extends Error {
  readonly issues: ReadonlyArray<SchemaIssue>;

  constructor(issues: ReadonlyArray<SchemaIssue>) {
    const first = issues[0];
    const pathStr = first?.path?.length ? `${first.path.join('.')}: ` : '';
    super(first ? `Validation failed at ${pathStr}${first.message}` : 'Validation failed');
    this.name = 'SchemaError';
    this.issues = issues;
  }
}

export type SafeParseResult<T> =
  | { readonly success: true; readonly data: T }
  | { readonly success: false; readonly error: SchemaError };

export interface StringCheck {
  readonly kind:
    | 'min'
    | 'max'
    | 'length'
    | 'email'
    | 'url'
    | 'uuid'
    | 'regex'
    | 'startsWith'
    | 'endsWith'
    | 'includes'
    | 'trim'
    | 'toLowerCase'
    | 'toUpperCase';
  readonly value?: number | string | RegExp;
  readonly message?: string;
}

export interface NumberCheck {
  readonly kind:
    | 'min'
    | 'max'
    | 'gt'
    | 'lt'
    | 'int'
    | 'finite'
    | 'multipleOf';
  readonly value?: number;
  readonly message?: string;
}

export interface ArrayCheck {
  readonly kind: 'min' | 'max' | 'length';
  readonly value: number;
  readonly message?: string;
}

export interface UploadedFile {
  readonly name: string;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly data: Uint8Array;
  text(): string;
  arrayBuffer(): ArrayBuffer;
  toFile(): File;
}

export interface BinaryCheck {
  readonly kind: 'minBytes' | 'maxBytes' | 'exactBytes';
  readonly value: number;
  readonly message?: string;
}

export interface FileCheck {
  readonly kind: 'minSize' | 'maxSize' | 'mime';
  readonly value: number | readonly string[];
  readonly message?: string;
}

export interface DateCheck {
  readonly kind: 'min' | 'max';
  readonly value: number;
  readonly message?: string;
}

export type ObjectUnknownKeys = 'strip' | 'passthrough' | 'strict';

export type SchemaDef =
  | { readonly kind: 'string'; readonly checks: readonly StringCheck[]; readonly coerce?: boolean }
  | { readonly kind: 'number'; readonly checks: readonly NumberCheck[]; readonly coerce?: boolean }
  | { readonly kind: 'boolean'; readonly coerce?: boolean }
  | { readonly kind: 'bigint'; readonly coerce?: boolean }
  | { readonly kind: 'date'; readonly checks: readonly DateCheck[]; readonly coerce?: boolean }
  | { readonly kind: 'binary'; readonly checks: readonly BinaryCheck[] }
  | { readonly kind: 'file'; readonly checks: readonly FileCheck[] }
  | { readonly kind: 'null' }
  | { readonly kind: 'undefined' }
  | { readonly kind: 'any' }
  | { readonly kind: 'unknown' }
  | { readonly kind: 'never' }
  | { readonly kind: 'literal'; readonly value: string | number | boolean | null }
  | { readonly kind: 'enum'; readonly values: readonly string[] }
  | {
      readonly kind: 'object';
      readonly shape: Record<string, SchemaLike>;
      readonly unknownKeys: ObjectUnknownKeys;
    }
  | { readonly kind: 'array'; readonly item: SchemaLike; readonly checks: readonly ArrayCheck[] }
  | { readonly kind: 'tuple'; readonly items: readonly SchemaLike[] }
  | { readonly kind: 'record'; readonly key: SchemaLike; readonly value: SchemaLike }
  | { readonly kind: 'union'; readonly options: readonly SchemaLike[] }
  | {
      readonly kind: 'discriminatedUnion';
      readonly discriminator: string;
      readonly options: readonly SchemaLike[];
      readonly map: ReadonlyMap<string | number | boolean, SchemaLike>;
    }
  | { readonly kind: 'intersection'; readonly left: SchemaLike; readonly right: SchemaLike }
  | { readonly kind: 'optional'; readonly inner: SchemaLike }
  | { readonly kind: 'nullable'; readonly inner: SchemaLike }
  | { readonly kind: 'default'; readonly inner: SchemaLike; readonly defaultValue: unknown | (() => unknown) }
  | { readonly kind: 'transform'; readonly inner: SchemaLike; readonly fn: (val: any) => any }
  | { readonly kind: 'refine'; readonly inner: SchemaLike; readonly fn: (val: any) => boolean; readonly message: string }
  | { readonly kind: 'pipe'; readonly from: SchemaLike; readonly to: SchemaLike }
  | { readonly kind: 'lazy'; readonly getter: () => SchemaLike };

export interface SchemaLike<Output = any, Input = any> extends StandardSchemaV1<Input, Output> {
  readonly _def: SchemaDef;
  readonly _isRppSchema: true;
  parse(input: unknown): Output;
  safeParse(input: unknown): SafeParseResult<Output>;
  is(input: unknown): input is Output;
  assert(input: unknown): asserts input is Output;
  stringify(value: Output): string;
  parseJson(json: string): Output;
  toNativeIR(): NativeSchemaIR | null;
  compile(): this;
}

/**
 * Compact JSON-serializable schema IR sent to the Rust native engine
 * for zero-JS-wakeup pre-validation on Tokio worker threads.
 */
export type NativeSchemaIR =
  | { t: 'string'; min?: number; max?: number; len?: number; email?: boolean; uuid?: boolean; startsWith?: string; endsWith?: string; pattern?: string; coerce?: boolean }
  | { t: 'number'; min?: number; max?: number; gt?: number; lt?: number; int?: boolean; coerce?: boolean }
  | { t: 'boolean'; coerce?: boolean }
  | { t: 'null' }
  | { t: 'any' }
  | { t: 'literal'; v: string | number | boolean | null }
  | { t: 'enum'; values: string[] }
  | { t: 'object'; fields: Array<{ k: string; s: NativeSchemaIR; opt: boolean }>; mode: ObjectUnknownKeys }
  | { t: 'array'; item: NativeSchemaIR; min?: number; max?: number; len?: number }
  | { t: 'union'; options: NativeSchemaIR[] }
  | { t: 'optional'; inner: NativeSchemaIR }
  | { t: 'nullable'; inner: NativeSchemaIR };

export type InferInput<T extends StandardSchemaV1> = StandardSchemaV1.InferInput<T>;
export type InferOutput<T extends StandardSchemaV1> = StandardSchemaV1.InferOutput<T>;

type OptionalKeys<Shape extends Record<string, SchemaLike>> = {
  [K in keyof Shape]: undefined extends InferOutput<Shape[K]> ? K : never;
}[keyof Shape];

type RequiredKeys<Shape extends Record<string, SchemaLike>> = Exclude<keyof Shape, OptionalKeys<Shape>>;

export type ObjectOutput<Shape extends Record<string, SchemaLike>> = Prettify<
  { [K in RequiredKeys<Shape>]: InferOutput<Shape[K]> } &
  { [K in OptionalKeys<Shape>]?: InferOutput<Shape[K]> }
>;

type OptionalInputKeys<Shape extends Record<string, SchemaLike>> = {
  [K in keyof Shape]: undefined extends InferInput<Shape[K]> ? K : never;
}[keyof Shape];

type RequiredInputKeys<Shape extends Record<string, SchemaLike>> = Exclude<keyof Shape, OptionalInputKeys<Shape>>;

export type ObjectInput<Shape extends Record<string, SchemaLike>> = Prettify<
  { [K in RequiredInputKeys<Shape>]: InferInput<Shape[K]> } &
  { [K in OptionalInputKeys<Shape>]?: InferInput<Shape[K]> }
>;

export type TupleOutput<Items extends readonly SchemaLike[]> = {
  [K in keyof Items]: Items[K] extends SchemaLike ? InferOutput<Items[K]> : never;
};

export type TupleInput<Items extends readonly SchemaLike[]> = {
  [K in keyof Items]: Items[K] extends SchemaLike ? InferInput<Items[K]> : never;
};
