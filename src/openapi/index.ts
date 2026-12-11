import { isRppSchema } from '../schema/builders.js';
import { defToJsonSchema, isOptionalSchemaDef } from '../schema/json-schema.js';
import type {
  HttpMethod,
  OpenApiOptions,
  OpenApiResponseSpec,
  RouteSchemas,
} from '../server/types.js';

export interface OpenApiRouteMeta {
  readonly method: HttpMethod;
  readonly pattern: string;
  readonly defaultStatus: number;
  readonly paramNames: readonly string[];
  readonly hasOptionalParams: boolean;
  readonly schemas?: RouteSchemas<any, any, any, any, any, any>;
}

function toOpenApiPath(pattern: string): string {
  // Convert `:id`, `:id{[0-9]+}`, `:id?`, `*filepath` into OpenAPI `{id}` / `{filepath}`
  return pattern
    .split('/')
    .map((seg) => {
      if (!seg) return seg;
      if (seg.startsWith('*')) {
        const name = seg.slice(1).replace(/\?$/, '') || 'wildcard';
        return `{${name}}`;
      }
      if (seg.startsWith('{*')) {
        const name = seg.slice(2, -1).replace(/\?$/, '') || 'wildcard';
        return `{${name}}`;
      }
      return seg.replace(/:([A-Za-z_][\w]*)(?:\{[^}]*\})?\??/g, '{$1}');
    })
    .join('/');
}

function standardSchemaToJsonSchema(schema: unknown): Record<string, unknown> {
  if (!schema || typeof schema !== 'object') return {};
  if (isRppSchema(schema)) {
    return defToJsonSchema(schema._def);
  }
  // Support Standard JSON Schema v1 (`~standard.jsonSchema.input`) when third-party libraries provide it
  const std = (schema as any)['~standard'];
  if (std?.jsonSchema?.input && typeof std.jsonSchema.input === 'function') {
    try {
      return std.jsonSchema.input({ target: 'draft-2020-12' }) ?? {};
    } catch {
      return {};
    }
  }
  return {};
}

function extractObjectParamSpecs(
  schema: unknown,
  location: 'path' | 'query' | 'header',
): Array<Record<string, unknown>> {
  if (isRppSchema(schema) && schema._def.kind === 'object') {
    const out: Array<Record<string, unknown>> = [];
    for (const [name, field] of Object.entries(schema._def.shape)) {
      const required = location === 'path' ? true : !isOptionalSchemaDef(field._def);
      out.push({
        name,
        in: location,
        required,
        schema: defToJsonSchema(field._def),
      });
    }
    return out;
  }
  const json = standardSchemaToJsonSchema(schema);
  if (json.type === 'object' && json.properties && typeof json.properties === 'object') {
    const reqSet = new Set<string>(Array.isArray(json.required) ? (json.required as string[]) : []);
    return Object.entries(json.properties as Record<string, unknown>).map(([name, propSchema]) => ({
      name,
      in: location,
      required: location === 'path' ? true : reqSet.has(name),
      schema: propSchema,
    }));
  }
  return [];
}

function detectRequestContentType(bodySchema: unknown): string {
  if (isRppSchema(bodySchema)) {
    if (bodySchema._def.kind === 'binary') return 'application/octet-stream';
    if (bodySchema._def.kind === 'file') return 'multipart/form-data';
    if (bodySchema._def.kind === 'object') {
      for (const field of Object.values(bodySchema._def.shape)) {
        const k = field._def.kind;
        if (k === 'file' || k === 'binary') return 'multipart/form-data';
      }
    }
  }
  return 'application/json';
}

export function generateOpenApiDocument(
  routes: readonly OpenApiRouteMeta[],
  options: OpenApiOptions = {},
): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};

  for (const route of routes) {
    // Skip HEAD/OPTIONS internal routes unless explicitly annotated
    if (route.method === 'HEAD') continue;
    const oaPath = toOpenApiPath(route.pattern);
    const methodKey = route.method.toLowerCase();
    const schemas = route.schemas;

    const parameters: Array<Record<string, unknown>> = [];
    if (schemas?.params) {
      parameters.push(...extractObjectParamSpecs(schemas.params, 'path'));
    } else if (route.paramNames.length > 0) {
      for (const pName of route.paramNames) {
        parameters.push({
          name: pName === '*' ? 'wildcard' : pName,
          in: 'path',
          required: true,
          schema: { type: 'string' },
        });
      }
    }
    if (schemas?.query) {
      parameters.push(...extractObjectParamSpecs(schemas.query, 'query'));
    }
    if (schemas?.headers) {
      parameters.push(...extractObjectParamSpecs(schemas.headers, 'header'));
    }

    const operation: Record<string, unknown> = {};
    if (schemas?.summary) operation.summary = schemas.summary;
    if (schemas?.description) operation.description = schemas.description;
    if (schemas?.tags && schemas.tags.length > 0) operation.tags = [...schemas.tags];
    if (schemas?.operationId) operation.operationId = schemas.operationId;
    if (schemas?.deprecated) operation.deprecated = true;
    if (schemas?.security !== undefined) {
      operation.security = schemas.security.map((req) => {
        const obj: Record<string, string[]> = {};
        for (const [scheme, scopes] of Object.entries(req)) {
          obj[scheme] = [...scopes];
        }
        return obj;
      });
    }
    if (parameters.length > 0) operation.parameters = parameters;

    if (schemas?.body) {
      const ct = detectRequestContentType(schemas.body);
      operation.requestBody = {
        required: true,
        content: {
          [ct]: {
            schema: standardSchemaToJsonSchema(schemas.body),
          },
        },
      };
    }

    const statusStr = String(route.defaultStatus || 200);
    const responses: Record<string, unknown> = {};

    const isStandardSchema = (v: unknown): boolean =>
      typeof v === 'object' && v !== null && '~standard' in v;

    const buildResponseEntry = (
      code: string,
      spec: unknown,
    ): Record<string, unknown> => {
      if (isStandardSchema(spec)) {
        return {
          description: defaultStatusDescription(code),
          content: {
            'application/json': {
              schema: standardSchemaToJsonSchema(spec),
            },
          },
        };
      }
      const typed = spec as OpenApiResponseSpec;
      const entry: Record<string, unknown> = {
        description: typed.description ?? defaultStatusDescription(code),
      };
      if (typed.headers && Object.keys(typed.headers).length > 0) {
        entry.headers = typed.headers;
      }
      if (typed.schema) {
        const ct = typed.contentType ?? 'application/json';
        entry.content = {
          [ct]: {
            schema: standardSchemaToJsonSchema(typed.schema),
          },
        };
      }
      return entry;
    };

    if (schemas?.responses && Object.keys(schemas.responses).length > 0) {
      for (const [code, spec] of Object.entries(schemas.responses)) {
        responses[String(code)] = buildResponseEntry(String(code), spec);
      }
      if (schemas.response && !(statusStr in responses)) {
        responses[statusStr] = buildResponseEntry(statusStr, schemas.response);
      }
    } else {
      const responseEntry: Record<string, unknown> = {
        description: defaultStatusDescription(statusStr),
      };
      if (schemas?.response) {
        responseEntry.content = {
          'application/json': {
            schema: standardSchemaToJsonSchema(schemas.response),
          },
        };
      }
      responses[statusStr] = responseEntry;
    }

    if (
      (schemas?.params || schemas?.query || schemas?.headers || schemas?.body) &&
      !('400' in responses)
    ) {
      responses['400'] = {
        description: 'Validation failed',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                error: { type: 'string' },
                issues: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      message: { type: 'string' },
                      path: { type: 'array', items: { type: 'string' } },
                    },
                    required: ['message'],
                  },
                },
              },
              required: ['error', 'issues'],
            },
          },
        },
      };
    }
    operation.responses = responses;

    paths[oaPath] ??= {};
    paths[oaPath]![methodKey] = operation;
  }

  const doc: Record<string, unknown> = {
    openapi: '3.1.0',
    info: {
      title: options.title ?? '@dovocode/rpp API',
      version: options.version ?? '1.0.0',
      ...(options.description ? { description: options.description } : {}),
    },
    paths,
  };

  if (options.servers && options.servers.length > 0) {
    doc.servers = options.servers.map((s) => ({
      url: s.url,
      ...(s.description ? { description: s.description } : {}),
    }));
  }
  if (options.securitySchemes && Object.keys(options.securitySchemes).length > 0) {
    doc.components = { securitySchemes: options.securitySchemes };
  }
  if (options.security && options.security.length > 0) {
    doc.security = options.security.map((req) => {
      const obj: Record<string, string[]> = {};
      for (const [scheme, scopes] of Object.entries(req)) {
        obj[scheme] = [...scopes];
      }
      return obj;
    });
  }

  return doc;
}

function defaultStatusDescription(code: string): string {
  switch (code) {
    case '200':
      return 'Success';
    case '201':
      return 'Created';
    case '202':
      return 'Accepted';
    case '204':
      return 'No Content';
    case '400':
      return 'Bad Request';
    case '401':
      return 'Unauthorized';
    case '403':
      return 'Forbidden';
    case '404':
      return 'Not Found';
    case '409':
      return 'Conflict';
    case '422':
      return 'Unprocessable Entity';
    case '429':
      return 'Too Many Requests';
    case '500':
      return 'Internal Server Error';
    default:
      return `HTTP ${code}`;
  }
}

export function renderDocsHtml(specPath: string, title: string): string {
  const escapedTitle = title
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const escapedSpec = specPath.replace(/"/g, '&quot;');
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapedTitle}</title>
  </head>
  <body>
    <script id="api-reference" data-url="${escapedSpec}"></script>
    <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
  </body>
</html>`;
}
