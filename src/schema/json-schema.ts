import type { SchemaDef, SchemaLike } from './types.js';

export function isOptionalSchemaDef(def: SchemaDef): boolean {
  return (
    def.kind === 'optional' ||
    def.kind === 'default' ||
    ((def.kind === 'transform' || def.kind === 'refine') && isOptionalSchemaDef(def.inner._def))
  );
}

export function defToJsonSchema(def: SchemaDef): Record<string, unknown> {
  switch (def.kind) {
    case 'string': {
      const out: Record<string, unknown> = { type: 'string' };
      for (const chk of def.checks) {
        if (chk.kind === 'min' && typeof chk.value === 'number') out.minLength = chk.value;
        else if (chk.kind === 'max' && typeof chk.value === 'number') out.maxLength = chk.value;
        else if (chk.kind === 'length' && typeof chk.value === 'number') {
          out.minLength = chk.value;
          out.maxLength = chk.value;
        } else if (chk.kind === 'email') out.format = 'email';
        else if (chk.kind === 'url') out.format = 'uri';
        else if (chk.kind === 'uuid') out.format = 'uuid';
        else if (chk.kind === 'regex' && chk.value instanceof RegExp) out.pattern = chk.value.source;
      }
      return out;
    }

    case 'number': {
      let isInt = false;
      const out: Record<string, unknown> = { type: 'number' };
      for (const chk of def.checks) {
        if (chk.kind === 'int') isInt = true;
        else if (chk.kind === 'min' && typeof chk.value === 'number') out.minimum = chk.value;
        else if (chk.kind === 'max' && typeof chk.value === 'number') out.maximum = chk.value;
        else if (chk.kind === 'gt' && typeof chk.value === 'number') out.exclusiveMinimum = chk.value;
        else if (chk.kind === 'lt' && typeof chk.value === 'number') out.exclusiveMaximum = chk.value;
        else if (chk.kind === 'multipleOf' && typeof chk.value === 'number') {
          out.multipleOf = chk.value;
        }
      }
      if (isInt) out.type = 'integer';
      return out;
    }

    case 'boolean':
      return { type: 'boolean' };

    case 'bigint':
      return { type: 'integer', format: 'int64' };

    case 'date':
      return { type: 'string', format: 'date-time' };

    case 'binary':
    case 'file':
      return { type: 'string', contentEncoding: 'binary' };

    case 'null':
      return { type: 'null' };

    case 'undefined':
    case 'any':
    case 'unknown':
      return {};

    case 'never':
      return { not: {} };

    case 'literal':
      return { const: def.value };

    case 'enum':
      return { type: 'string', enum: [...def.values] };

    case 'object': {
      const properties: Record<string, unknown> = {};
      const required: string[] = [];
      for (const [key, fieldSchema] of Object.entries(def.shape)) {
        properties[key] = schemaLikeToJsonSchema(fieldSchema);
        if (!isOptionalSchemaDef(fieldSchema._def)) {
          required.push(key);
        }
      }
      const out: Record<string, unknown> = {
        type: 'object',
        properties,
      };
      if (required.length > 0) out.required = required;
      if (def.unknownKeys === 'strict') out.additionalProperties = false;
      return out;
    }

    case 'array': {
      const out: Record<string, unknown> = {
        type: 'array',
        items: schemaLikeToJsonSchema(def.item),
      };
      for (const chk of def.checks) {
        if (chk.kind === 'min') out.minItems = chk.value;
        else if (chk.kind === 'max') out.maxItems = chk.value;
        else if (chk.kind === 'length') {
          out.minItems = chk.value;
          out.maxItems = chk.value;
        }
      }
      return out;
    }

    case 'tuple':
      return {
        type: 'array',
        prefixItems: def.items.map((it) => schemaLikeToJsonSchema(it)),
        minItems: def.items.length,
        maxItems: def.items.length,
      };

    case 'record':
      return {
        type: 'object',
        additionalProperties: schemaLikeToJsonSchema(def.value),
      };

    case 'union':
      return {
        anyOf: def.options.map((opt) => schemaLikeToJsonSchema(opt)),
      };

    case 'discriminatedUnion':
      return {
        oneOf: def.options.map((opt) => schemaLikeToJsonSchema(opt)),
        discriminator: { propertyName: def.discriminator },
      };

    case 'intersection':
      return {
        allOf: [schemaLikeToJsonSchema(def.left), schemaLikeToJsonSchema(def.right)],
      };

    case 'optional':
      return schemaLikeToJsonSchema(def.inner);

    case 'nullable': {
      const inner = schemaLikeToJsonSchema(def.inner);
      if (typeof inner.type === 'string') {
        return { ...inner, type: [inner.type, 'null'] };
      }
      return { anyOf: [inner, { type: 'null' }] };
    }

    case 'default': {
      const inner = schemaLikeToJsonSchema(def.inner);
      if (typeof def.defaultValue !== 'function') {
        return { ...inner, default: def.defaultValue };
      }
      return inner;
    }

    case 'transform':
    case 'refine':
      return schemaLikeToJsonSchema(def.inner);
  }
}

export function schemaLikeToJsonSchema(schema: SchemaLike): Record<string, unknown> {
  return defToJsonSchema(schema._def);
}
