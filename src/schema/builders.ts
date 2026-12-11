import type { StandardSchemaV1 } from '@standard-schema/spec';
import {
  compileSchema,
  defToNativeIR,
  FAIL,
  type CompiledSchema,
} from './compiler.js';
import { defToJsonSchema } from './json-schema.js';
import {
  SchemaError,
  type ArrayCheck,
  type BinaryCheck,
  type Branded,
  type DateCheck,
  type FileCheck,
  type InferInput,
  type InferOutput,
  type NativeSchemaIR,
  type NumberCheck,
  type ObjectInput,
  type ObjectOutput,
  type ObjectUnknownKeys,
  type Prettify,
  type SafeParseResult,
  type SchemaDef,
  type SchemaLike,
  type StringCheck,
  type TupleInput,
  type TupleOutput,
  type UploadedFile,
} from './types.js';

export class BaseSchema<Output, Input = Output> implements SchemaLike<Output, Input> {
  readonly _def: SchemaDef;
  readonly _isRppSchema = true as const;
  private _cache: CompiledSchema<Output> | undefined;
  readonly '~standard': StandardSchemaV1.Props<Input, Output>;

  constructor(def: SchemaDef) {
    this._def = def;
    const self = this;
    this['~standard'] = {
      version: 1,
      vendor: 'rpp',
      validate(value: unknown): StandardSchemaV1.Result<Output> {
        return self._getCompiled().validate(value);
      },
    };
  }

  private _getCompiled(): CompiledSchema<Output> {
    let c = this._cache;
    if (c === undefined) {
      c = compileSchema<Output>(this);
      this._cache = c;
      this.is = c.is;
      this.parse = c.parse;
      this.stringify = c.stringify;
      (this['~standard'] as { validate: typeof c.validate }).validate = c.validate;
    }
    return c;
  }

  compile(): this {
    this._getCompiled();
    return this;
  }

  parse(input: unknown): Output {
    return this._getCompiled().parse(input);
  }

  safeParse(input: unknown): SafeParseResult<Output> {
    const c = this._getCompiled();
    const res = c.fastParse(input);
    if (res !== FAIL) {
      return { success: true, data: res };
    }
    return { success: false, error: new SchemaError(c.collect(input)) };
  }

  is(input: unknown): input is Output {
    return this._getCompiled().is(input);
  }

  assert(input: unknown): asserts input is Output {
    this._getCompiled().parse(input);
  }

  stringify(value: Output): string {
    return this._getCompiled().stringify(value);
  }

  parseJson(json: string): Output {
    let parsed: unknown;
    try {
      parsed = JSON.parse(json);
    } catch (err) {
      throw new SchemaError([
        { message: err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON' },
      ]);
    }
    return this.parse(parsed);
  }

  toNativeIR(): NativeSchemaIR | null {
    return defToNativeIR(this._def);
  }

  toJsonSchema(): Record<string, unknown> {
    return defToJsonSchema(this._def);
  }

  optional(): BaseSchema<Output | undefined, Input | undefined> {
    return new BaseSchema<Output | undefined, Input | undefined>({
      kind: 'optional',
      inner: this,
    });
  }

  nullable(): BaseSchema<Output | null, Input | null> {
    return new BaseSchema<Output | null, Input | null>({
      kind: 'nullable',
      inner: this,
    });
  }

  nullish(): BaseSchema<Output | null | undefined, Input | null | undefined> {
    return this.nullable().optional();
  }

  default(
    defaultValue: Output | (() => Output),
  ): BaseSchema<Exclude<Output, undefined>, Input | undefined> {
    return new BaseSchema<Exclude<Output, undefined>, Input | undefined>({
      kind: 'default',
      inner: this,
      defaultValue,
    });
  }

  transform<NextOutput>(
    fn: (val: Output) => NextOutput,
  ): BaseSchema<NextOutput, Input> {
    return new BaseSchema<NextOutput, Input>({
      kind: 'transform',
      inner: this,
      fn,
    });
  }

  refine(
    fn: (val: Output) => boolean,
    message = 'Refinement failed',
  ): BaseSchema<Output, Input> {
    return new BaseSchema<Output, Input>({
      kind: 'refine',
      inner: this,
      fn,
      message,
    });
  }

  /** Chains the output of this schema as the input to `next` schema. */
  pipe<Next extends SchemaLike<any, any>>(
    next: Next,
  ): BaseSchema<InferOutput<Next>, Input> {
    return new BaseSchema<InferOutput<Next>, Input>({
      kind: 'pipe',
      from: this,
      to: next,
    });
  }

  /** Attaches a compile-time nominal brand with zero runtime overhead. */
  brand<B extends string | symbol = string>(): BaseSchema<Branded<Output, B>, Input> {
    return new BaseSchema<Branded<Output, B>, Input>(this._def);
  }

  array(): ArraySchema<BaseSchema<Output, Input>> {
    return new ArraySchema<BaseSchema<Output, Input>>(this);
  }
}

export class StringSchema<Input = string> extends BaseSchema<string, Input> {
  private readonly _checks: readonly StringCheck[];
  private readonly _coerce: boolean;

  constructor(checks: readonly StringCheck[] = [], coerce = false) {
    super({ kind: 'string', checks, coerce });
    this._checks = checks;
    this._coerce = coerce;
  }

  private _add(check: StringCheck): StringSchema<Input> {
    return new StringSchema<Input>([...this._checks, check], this._coerce);
  }

  min(length: number, message?: string): StringSchema<Input> {
    return this._add({ kind: 'min', value: length, message });
  }

  max(length: number, message?: string): StringSchema<Input> {
    return this._add({ kind: 'max', value: length, message });
  }

  length(len: number, message?: string): StringSchema<Input> {
    return this._add({ kind: 'length', value: len, message });
  }

  nonempty(message?: string): StringSchema<Input> {
    return this.min(1, message ?? 'String must not be empty');
  }

  email(message?: string): StringSchema<Input> {
    return this._add({ kind: 'email', message });
  }

  url(message?: string): StringSchema<Input> {
    return this._add({ kind: 'url', message });
  }

  uuid(message?: string): StringSchema<Input> {
    return this._add({ kind: 'uuid', message });
  }

  regex(pattern: RegExp, message?: string): StringSchema<Input> {
    return this._add({ kind: 'regex', value: pattern, message });
  }

  startsWith(prefix: string, message?: string): StringSchema<Input> {
    return this._add({ kind: 'startsWith', value: prefix, message });
  }

  endsWith(suffix: string, message?: string): StringSchema<Input> {
    return this._add({ kind: 'endsWith', value: suffix, message });
  }

  includes(substring: string, message?: string): StringSchema<Input> {
    return this._add({ kind: 'includes', value: substring, message });
  }

  trim(): StringSchema<Input> {
    return this._add({ kind: 'trim' });
  }

  toLowerCase(): StringSchema<Input> {
    return this._add({ kind: 'toLowerCase' });
  }

  toUpperCase(): StringSchema<Input> {
    return this._add({ kind: 'toUpperCase' });
  }
}

export class NumberSchema<Input = number> extends BaseSchema<number, Input> {
  private readonly _checks: readonly NumberCheck[];
  private readonly _coerce: boolean;

  constructor(checks: readonly NumberCheck[] = [], coerce = false) {
    super({ kind: 'number', checks, coerce });
    this._checks = checks;
    this._coerce = coerce;
  }

  private _add(check: NumberCheck): NumberSchema<Input> {
    return new NumberSchema<Input>([...this._checks, check], this._coerce);
  }

  min(value: number, message?: string): NumberSchema<Input> {
    return this._add({ kind: 'min', value, message });
  }

  max(value: number, message?: string): NumberSchema<Input> {
    return this._add({ kind: 'max', value, message });
  }

  gt(value: number, message?: string): NumberSchema<Input> {
    return this._add({ kind: 'gt', value, message });
  }

  lt(value: number, message?: string): NumberSchema<Input> {
    return this._add({ kind: 'lt', value, message });
  }

  int(message?: string): NumberSchema<Input> {
    return this._add({ kind: 'int', message });
  }

  finite(message?: string): NumberSchema<Input> {
    return this._add({ kind: 'finite', message });
  }

  positive(message?: string): NumberSchema<Input> {
    return this.gt(0, message ?? 'Number must be positive');
  }

  nonnegative(message?: string): NumberSchema<Input> {
    return this.min(0, message ?? 'Number must be non-negative');
  }

  negative(message?: string): NumberSchema<Input> {
    return this.lt(0, message ?? 'Number must be negative');
  }

  multipleOf(value: number, message?: string): NumberSchema<Input> {
    return this._add({ kind: 'multipleOf', value, message });
  }
}

export class DateSchema<Input = Date> extends BaseSchema<Date, Input> {
  private readonly _checks: readonly DateCheck[];
  private readonly _coerce: boolean;

  constructor(checks: readonly DateCheck[] = [], coerce = false) {
    super({ kind: 'date', checks, coerce });
    this._checks = checks;
    this._coerce = coerce;
  }

  min(date: Date, message?: string): DateSchema<Input> {
    return new DateSchema<Input>(
      [...this._checks, { kind: 'min', value: date.getTime(), message }],
      this._coerce,
    );
  }

  max(date: Date, message?: string): DateSchema<Input> {
    return new DateSchema<Input>(
      [...this._checks, { kind: 'max', value: date.getTime(), message }],
      this._coerce,
    );
  }
}

export class BinarySchema extends BaseSchema<Uint8Array> {
  private readonly _checks: readonly BinaryCheck[];

  constructor(checks: readonly BinaryCheck[] = []) {
    super({ kind: 'binary', checks });
    this._checks = checks;
  }

  minBytes(bytes: number, message?: string): BinarySchema {
    return new BinarySchema([...this._checks, { kind: 'minBytes', value: bytes, message }]);
  }

  maxBytes(bytes: number, message?: string): BinarySchema {
    return new BinarySchema([...this._checks, { kind: 'maxBytes', value: bytes, message }]);
  }

  exactBytes(bytes: number, message?: string): BinarySchema {
    return new BinarySchema([...this._checks, { kind: 'exactBytes', value: bytes, message }]);
  }
}

export class FileSchema extends BaseSchema<UploadedFile> {
  private readonly _checks: readonly FileCheck[];

  constructor(checks: readonly FileCheck[] = []) {
    super({ kind: 'file', checks });
    this._checks = checks;
  }

  minSize(bytes: number, message?: string): FileSchema {
    return new FileSchema([...this._checks, { kind: 'minSize', value: bytes, message }]);
  }

  maxSize(bytes: number, message?: string): FileSchema {
    return new FileSchema([...this._checks, { kind: 'maxSize', value: bytes, message }]);
  }

  mime(types: string | readonly string[], message?: string): FileSchema {
    const list = typeof types === 'string' ? [types] : [...types];
    return new FileSchema([...this._checks, { kind: 'mime', value: list, message }]);
  }
}

export class ArraySchema<Item extends SchemaLike> extends BaseSchema<
  Array<InferOutput<Item>>,
  Array<InferInput<Item>>
> {
  readonly element: Item;
  private readonly _checks: readonly ArrayCheck[];

  constructor(item: Item, checks: readonly ArrayCheck[] = []) {
    super({ kind: 'array', item, checks });
    this.element = item;
    this._checks = checks;
  }

  min(length: number, message?: string): ArraySchema<Item> {
    return new ArraySchema(this.element, [...this._checks, { kind: 'min', value: length, message }]);
  }

  max(length: number, message?: string): ArraySchema<Item> {
    return new ArraySchema(this.element, [...this._checks, { kind: 'max', value: length, message }]);
  }

  length(len: number, message?: string): ArraySchema<Item> {
    return new ArraySchema(this.element, [...this._checks, { kind: 'length', value: len, message }]);
  }

  nonempty(message?: string): ArraySchema<Item> {
    return this.min(1, message ?? 'Array must not be empty');
  }
}

export class ObjectSchema<Shape extends Record<string, SchemaLike>> extends BaseSchema<
  ObjectOutput<Shape>,
  ObjectInput<Shape>
> {
  readonly shape: Shape;
  private readonly _unknownKeys: ObjectUnknownKeys;

  constructor(shape: Shape, unknownKeys: ObjectUnknownKeys = 'strip') {
    super({ kind: 'object', shape, unknownKeys });
    this.shape = shape;
    this._unknownKeys = unknownKeys;
  }

  strict(): ObjectSchema<Shape> {
    return new ObjectSchema(this.shape, 'strict');
  }

  passthrough(): ObjectSchema<Shape> {
    return new ObjectSchema(this.shape, 'passthrough');
  }

  strip(): ObjectSchema<Shape> {
    return new ObjectSchema(this.shape, 'strip');
  }

  partial(): ObjectSchema<{
    [K in keyof Shape]: BaseSchema<InferOutput<Shape[K]> | undefined, InferInput<Shape[K]> | undefined>;
  }> {
    const nextShape: Record<string, SchemaLike> = {};
    for (const [k, field] of Object.entries(this.shape)) {
      nextShape[k] = new BaseSchema({ kind: 'optional', inner: field });
    }
    return new ObjectSchema(nextShape as any, this._unknownKeys);
  }

  pick<Keys extends keyof Shape>(
    keys: ReadonlyArray<Keys> | { [K in Keys]: true },
  ): ObjectSchema<Pick<Shape, Keys>> {
    const keyList = Array.isArray(keys) ? keys : (Object.keys(keys) as Keys[]);
    const nextShape: Record<string, SchemaLike> = {};
    for (const k of keyList) {
      nextShape[k as string] = this.shape[k]!;
    }
    return new ObjectSchema(nextShape as Pick<Shape, Keys>, this._unknownKeys);
  }

  omit<Keys extends keyof Shape>(
    keys: ReadonlyArray<Keys> | { [K in Keys]: true },
  ): ObjectSchema<Omit<Shape, Keys>> {
    const omitSet = new Set<PropertyKey>(
      Array.isArray(keys) ? keys : (Object.keys(keys) as Keys[]),
    );
    const nextShape: Record<string, SchemaLike> = {};
    for (const [k, field] of Object.entries(this.shape)) {
      if (!omitSet.has(k)) nextShape[k] = field;
    }
    return new ObjectSchema(nextShape as Omit<Shape, Keys>, this._unknownKeys);
  }

  extend<Extra extends Record<string, SchemaLike>>(
    extra: Extra,
  ): ObjectSchema<Prettify<Omit<Shape, keyof Extra> & Extra>> {
    return new ObjectSchema(
      { ...this.shape, ...extra } as Prettify<Omit<Shape, keyof Extra> & Extra>,
      this._unknownKeys,
    );
  }

  merge<Other extends Record<string, SchemaLike>>(
    other: ObjectSchema<Other>,
  ): ObjectSchema<Prettify<Omit<Shape, keyof Other> & Other>> {
    return this.extend(other.shape);
  }
}

export const s = {
  string: (): StringSchema => new StringSchema(),
  email: (message?: string): StringSchema => new StringSchema().email(message),
  uuid: (message?: string): StringSchema => new StringSchema().uuid(message),
  url: (message?: string): StringSchema => new StringSchema().url(message),
  number: (): NumberSchema => new NumberSchema(),
  int: (message?: string): NumberSchema => new NumberSchema().int(message),
  boolean: (): BaseSchema<boolean> => new BaseSchema<boolean>({ kind: 'boolean' }),
  bigint: (): BaseSchema<bigint> => new BaseSchema<bigint>({ kind: 'bigint' }),
  date: (): DateSchema => new DateSchema(),
  binary: (): BinarySchema => new BinarySchema(),
  file: (): FileSchema => new FileSchema(),
  null: (): BaseSchema<null> => new BaseSchema<null>({ kind: 'null' }),
  undefined: (): BaseSchema<undefined> => new BaseSchema<undefined>({ kind: 'undefined' }),
  any: (): BaseSchema<any> => new BaseSchema<any>({ kind: 'any' }),
  unknown: (): BaseSchema<unknown> => new BaseSchema<unknown>({ kind: 'unknown' }),
  never: (): BaseSchema<never> => new BaseSchema<never>({ kind: 'never' }),

  literal: <T extends string | number | boolean | null>(value: T): BaseSchema<T> =>
    new BaseSchema<T>({ kind: 'literal', value }),

  enum: <const T extends readonly [string, ...string[]]>(
    values: T,
  ): BaseSchema<T[number]> =>
    new BaseSchema<T[number]>({ kind: 'enum', values }),

  object: <Shape extends Record<string, SchemaLike>>(
    shape: Shape,
  ): ObjectSchema<Shape> => new ObjectSchema(shape),

  array: <Item extends SchemaLike>(item: Item): ArraySchema<Item> =>
    new ArraySchema(item),

  tuple: <const Items extends readonly [SchemaLike, ...SchemaLike[]]>(
    items: Items,
  ): BaseSchema<TupleOutput<Items>, TupleInput<Items>> =>
    new BaseSchema<TupleOutput<Items>, TupleInput<Items>>({ kind: 'tuple', items }),

  record: <
    V extends SchemaLike,
    K extends SchemaLike<string> = StringSchema,
  >(
    keyOrValue: K | V,
    maybeValue?: V,
  ): BaseSchema<Record<string, InferOutput<V>>, Record<string, InferInput<V>>> => {
    if (maybeValue !== undefined) {
      return new BaseSchema({ kind: 'record', key: keyOrValue, value: maybeValue });
    }
    return new BaseSchema({
      kind: 'record',
      key: new StringSchema(),
      value: keyOrValue,
    });
  },

  union: <const Options extends readonly [SchemaLike, SchemaLike, ...SchemaLike[]]>(
    options: Options,
  ): BaseSchema<InferOutput<Options[number]>, InferInput<Options[number]>> =>
    new BaseSchema({ kind: 'union', options }),

  discriminatedUnion: <
    Discriminator extends string,
    const Options extends readonly [
      ObjectSchema<any>,
      ObjectSchema<any>,
      ...ObjectSchema<any>[],
    ],
  >(
    discriminator: Discriminator,
    options: Options,
  ): BaseSchema<InferOutput<Options[number]>, InferInput<Options[number]>> => {
    const map = new Map<string | number | boolean, SchemaLike>();
    for (const opt of options) {
      const field = opt.shape[discriminator];
      if (!field || field._def.kind !== 'literal' || field._def.value === null) {
        throw new Error(
          `discriminatedUnion: option must have a literal field "${discriminator}"`,
        );
      }
      map.set(field._def.value, opt);
    }
    return new BaseSchema({
      kind: 'discriminatedUnion',
      discriminator,
      options,
      map,
    });
  },

  intersection: <A extends SchemaLike, B extends SchemaLike>(
    left: A,
    right: B,
  ): BaseSchema<
    Prettify<InferOutput<A> & InferOutput<B>>,
    Prettify<InferInput<A> & InferInput<B>>
  > => new BaseSchema({ kind: 'intersection', left, right }),

  /** Lazily resolves a schema for recursive / self-referential data structures (trees, ASTs, comments). */
  lazy: <Output, Input = Output>(
    getter: () => SchemaLike<Output, Input>,
  ): BaseSchema<Output, Input> =>
    new BaseSchema<Output, Input>({ kind: 'lazy', getter }),

  /** Pipes the validated/transformed output of `from` directly into `to`. */
  pipe: <A extends SchemaLike, B extends SchemaLike>(
    from: A,
    to: B,
  ): BaseSchema<InferOutput<B>, InferInput<A>> =>
    new BaseSchema<InferOutput<B>, InferInput<A>>({ kind: 'pipe', from, to }),

  coerce: {
    string: (): StringSchema<string | number | boolean | bigint> =>
      new StringSchema<string | number | boolean | bigint>([], true),
    number: (): NumberSchema<number | string> => new NumberSchema<number | string>([], true),
    int: (message?: string): NumberSchema<number | string> =>
      new NumberSchema<number | string>([], true).int(message),
    boolean: (): BaseSchema<boolean, boolean | string | number> =>
      new BaseSchema<boolean, boolean | string | number>({ kind: 'boolean', coerce: true }),
    bigint: (): BaseSchema<bigint, bigint | number | string> =>
      new BaseSchema<bigint, bigint | number | string>({ kind: 'bigint', coerce: true }),
    date: (): DateSchema<Date | string | number> =>
      new DateSchema<Date | string | number>([], true),
  },
} as const;

export namespace s {
  export type infer<T extends StandardSchemaV1> = InferOutput<T>;
  export type input<T extends StandardSchemaV1> = InferInput<T>;
  export type output<T extends StandardSchemaV1> = InferOutput<T>;
}

export function isRppSchema(schema: unknown): schema is SchemaLike {
  return (
    typeof schema === 'object' &&
    schema !== null &&
    '_isRppSchema' in schema &&
    (schema as SchemaLike)._isRppSchema === true
  );
}
