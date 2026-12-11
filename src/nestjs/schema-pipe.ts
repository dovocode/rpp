import { BadRequestException, type PipeTransform } from '@nestjs/common';
import type { StandardSchemaV1 } from '@standard-schema/spec';
import { isRppSchema } from '../schema/builders.js';
import { compileSchema, FAIL } from '../schema/compiler.js';

function normalizeIssues(issues: ReadonlyArray<StandardSchemaV1.Issue>) {
  return issues.map((issue) => {
    if (!issue.path || issue.path.length === 0) {
      return { message: issue.message };
    }
    return {
      message: issue.message,
      path: issue.path.map((seg) =>
        typeof seg === 'object' && seg !== null && 'key' in seg ? seg.key : seg,
      ),
    };
  });
}

/**
 * NestJS validation pipe accepting any Standard Schema v1 validator
 * (`rpp/schema`, Zod, Valibot, ArkType, or custom async schemas).
 */
export class StandardSchemaPipe<T extends StandardSchemaV1>
  implements PipeTransform<unknown, StandardSchemaV1.InferOutput<T> | Promise<StandardSchemaV1.InferOutput<T>>>
{
  private readonly fastParse?: (v: unknown) => unknown;
  private readonly collect?: (v: unknown) => ReadonlyArray<StandardSchemaV1.Issue>;
  private readonly schema: T;

  constructor(schema: T) {
    this.schema = schema;
    if (isRppSchema(schema)) {
      const compiled = compileSchema(schema);
      this.fastParse = compiled.fastParse;
      this.collect = compiled.collect;
    }
  }

  transform(value: unknown): StandardSchemaV1.InferOutput<T> | Promise<StandardSchemaV1.InferOutput<T>> {
    if (this.fastParse) {
      const parsed = this.fastParse(value);
      if (parsed !== FAIL) {
        return parsed as StandardSchemaV1.InferOutput<T>;
      }
      throw new BadRequestException({
        statusCode: 400,
        error: 'Bad Request',
        message: 'Validation failed',
        issues: normalizeIssues(this.collect!(value)),
      });
    }

    const result = this.schema['~standard'].validate(value);
    if (result instanceof Promise) {
      return result.then((awaited) => {
        if (awaited.issues) {
          throw new BadRequestException({
            statusCode: 400,
            error: 'Bad Request',
            message: 'Validation failed',
            issues: normalizeIssues(awaited.issues),
          });
        }
        return awaited.value as StandardSchemaV1.InferOutput<T>;
      });
    }

    if (result.issues) {
      throw new BadRequestException({
        statusCode: 400,
        error: 'Bad Request',
        message: 'Validation failed',
        issues: normalizeIssues(result.issues),
      });
    }
    return result.value as StandardSchemaV1.InferOutput<T>;
  }
}

/** Shorthand helper to create a StandardSchemaPipe for NestJS `@Body`, `@Query`, or `@Param`. */
export function schemaPipe<T extends StandardSchemaV1>(schema: T): StandardSchemaPipe<T> {
  return new StandardSchemaPipe(schema);
}
