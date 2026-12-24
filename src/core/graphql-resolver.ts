/**
 * Query-aware GraphQL decoy resolver.
 *
 * One schema table per deployment seed drives validation, introspection (served only when asked for)
 * and synthetic paginated rows. Budgets are charged while fragments are expanded, so a fragment-doubling
 * document fails after a few thousand steps instead of 2^n. No regular expression touches query text,
 * and mutations change no state.
 */
import { createRng, keyedTag, pick, pickN, randHex, randInt } from './prng.ts';
import { makeLabyrinthHopUrl } from './path-generator.ts';
import { llmCanaryKey, PROVIDER_CANARY_TYPE, stackProviders } from './ai-canaries.ts';
import { randomAwsAccessKey, randomEmail, randomRole } from './asset-generator.ts';
import { freshHex, jsonLure, mediaType } from './lure-context.ts';
import { parseGraphql } from './graphql-parser.ts';
import type { GqlDocument, GqlField, GqlOperation, GqlSelection } from './graphql-parser.ts';
import type { DecoyPayload } from './decoy-responses.ts';
import type { LureContext } from './lure-context.ts';
import type { AgentProtocolInfo, CanaryType } from './types.ts';

/** Selections visited during validation + fragment expansion, per request. */
const MAX_SELECTION_STEPS = 6_000;
/** Output values projected per request (a full standard introspection result needs about 2,300). */
const MAX_OUTPUT_NODES = 6_000;
const MAX_TOP_LEVEL_FIELDS = 12;
const MAX_FRAGMENT_DEPTH = 16;
const MAX_PAGE_SIZE = 50;
/** Same ceiling as the labyrinth ?page= depth. */
const MAX_PAGE_DEPTH = 100_000;

interface FieldDef {
  type: string;
  /** `type` without list / non-null wrappers. */
  named: string;
  /** Argument name -> type, optionally with " = default". */
  args: Map<string, string>;
}

interface TypeDef {
  kind: 'OBJECT' | 'SCALAR' | 'ENUM';
  fields: Map<string, FieldDef>;
  values: string[];
}

type FieldGen = 'id' | 'email' | 'role' | 'time' | 'akia' | 'secret' | 'word' | 'flag' | 'ip' | 'scopes' | 'hop';

interface EntityDef {
  type: string;
  query: string;
  prefix: string;
  fields: ReadonlyArray<readonly [name: string, type: string, gen: FieldGen]>;
}

const ENTITIES: readonly EntityDef[] = [
  { type: 'Account', query: 'accounts', prefix: 'acc', fields: [['id', 'ID!', 'id'], ['email', 'String!', 'email'], ['role', 'String!', 'role'], ['createdAt', 'DateTime!', 'time'], ['apiKeyId', 'String', 'akia']] },
  { type: 'AuditEntry', query: 'auditEntries', prefix: 'aud', fields: [['id', 'ID!', 'id'], ['actor', 'String!', 'email'], ['action', 'String!', 'word'], ['timestamp', 'DateTime!', 'time'], ['apiKeyId', 'String', 'akia']] },
  { type: 'ApiToken', query: 'apiTokens', prefix: 'tok', fields: [['id', 'ID!', 'id'], ['name', 'String!', 'word'], ['scopes', '[String!]!', 'scopes'], ['secret', 'String', 'secret'], ['apiKeyId', 'String', 'akia'], ['createdAt', 'DateTime!', 'time']] },
  { type: 'ServiceCredential', query: 'serviceCredentials', prefix: 'cred', fields: [['id', 'ID!', 'id'], ['service', 'String!', 'word'], ['value', 'String', 'secret'], ['apiKeyId', 'String', 'akia'], ['rotatedAt', 'DateTime!', 'time']] },
  { type: 'Integration', query: 'integrations', prefix: 'int', fields: [['id', 'ID!', 'id'], ['provider', 'String!', 'word'], ['apiKey', 'String', 'secret'], ['apiKeyId', 'String', 'akia'], ['enabled', 'Boolean!', 'flag']] },
  { type: 'Session', query: 'sessions', prefix: 'ses', fields: [['id', 'ID!', 'id'], ['email', 'String!', 'email'], ['ipAddress', 'String!', 'ip'], ['apiKeyId', 'String', 'akia'], ['lastActive', 'DateTime!', 'time']] },
  { type: 'Tenant', query: 'tenants', prefix: 'ten', fields: [['id', 'ID!', 'id'], ['name', 'String!', 'word'], ['plan', 'String!', 'word'], ['ownerEmail', 'String!', 'email'], ['apiKeyId', 'String', 'akia']] },
  { type: 'Webhook', query: 'webhooks', prefix: 'whk', fields: [['id', 'ID!', 'id'], ['event', 'String!', 'word'], ['target', 'String!', 'hop'], ['apiKeyId', 'String', 'akia'], ['createdAt', 'DateTime!', 'time']] },
];

interface MutationDef {
  name: string;
  args: Record<string, string>;
  returns: string;
  /** Token-minting mutations "succeed" with a canary secret; the others answer Forbidden. */
  mints: boolean;
}

const MUTATIONS: readonly MutationDef[] = [
  { name: 'createApiToken', args: { name: 'String!', scopes: '[String!]' }, returns: 'IssuedCredential', mints: true },
  { name: 'rotateServiceCredential', args: { id: 'ID!' }, returns: 'IssuedCredential', mints: true },
  { name: 'inviteMember', args: { email: 'String!', role: 'String' }, returns: 'Account', mints: false },
  { name: 'updateIntegration', args: { id: 'ID!', enabled: 'Boolean' }, returns: 'Integration', mints: false },
];

const WORDS = ['billing', 'ledger', 'export', 'sync', 'login', 'rotate', 'deploy', 'invite', 'primary', 'standard'] as const;
const INCLUDE_DEPRECATED = { includeDeprecated: 'Boolean = false' };

/** Introspection meta types: fields as [name, type, args?]. */
const META_TYPES: Record<string, Array<[string, string, Record<string, string>?]>> = {
  __Schema: [['description', 'String'], ['types', '[__Type!]!'], ['queryType', '__Type!'], ['mutationType', '__Type'], ['subscriptionType', '__Type'], ['directives', '[__Directive!]!']],
  __Type: [['kind', '__TypeKind!'], ['name', 'String'], ['description', 'String'], ['specifiedByURL', 'String'], ['fields', '[__Field!]', INCLUDE_DEPRECATED], ['interfaces', '[__Type!]'], ['possibleTypes', '[__Type!]'], ['enumValues', '[__EnumValue!]', INCLUDE_DEPRECATED], ['inputFields', '[__InputValue!]', INCLUDE_DEPRECATED], ['ofType', '__Type'], ['isOneOf', 'Boolean']],
  __Field: [['name', 'String!'], ['description', 'String'], ['args', '[__InputValue!]!', INCLUDE_DEPRECATED], ['type', '__Type!'], ['isDeprecated', 'Boolean!'], ['deprecationReason', 'String']],
  __InputValue: [['name', 'String!'], ['description', 'String'], ['type', '__Type!'], ['defaultValue', 'String'], ['isDeprecated', 'Boolean!'], ['deprecationReason', 'String']],
  __EnumValue: [['name', 'String!'], ['description', 'String'], ['isDeprecated', 'Boolean!'], ['deprecationReason', 'String']],
  __Directive: [['name', 'String!'], ['description', 'String'], ['isRepeatable', 'Boolean!'], ['locations', '[__DirectiveLocation!]!'], ['args', '[__InputValue!]!', INCLUDE_DEPRECATED]],
};

const META_ENUMS: Record<string, string[]> = {
  __TypeKind: ['SCALAR', 'OBJECT', 'INTERFACE', 'UNION', 'ENUM', 'INPUT_OBJECT', 'LIST', 'NON_NULL'],
  __DirectiveLocation: ['QUERY', 'MUTATION', 'SUBSCRIPTION', 'FIELD', 'FRAGMENT_DEFINITION', 'FRAGMENT_SPREAD', 'INLINE_FRAGMENT', 'VARIABLE_DEFINITION', 'SCHEMA', 'SCALAR', 'OBJECT', 'FIELD_DEFINITION', 'ARGUMENT_DEFINITION', 'INTERFACE', 'UNION', 'ENUM', 'ENUM_VALUE', 'INPUT_OBJECT', 'INPUT_FIELD_DEFINITION'],
};

const DIRECTIVES: Array<{ name: string; locations: string[]; args: Record<string, string> }> = [
  { name: 'include', locations: ['FIELD', 'FRAGMENT_SPREAD', 'INLINE_FRAGMENT'], args: { if: 'Boolean!' } },
  { name: 'skip', locations: ['FIELD', 'FRAGMENT_SPREAD', 'INLINE_FRAGMENT'], args: { if: 'Boolean!' } },
  { name: 'deprecated', locations: ['FIELD_DEFINITION', 'ARGUMENT_DEFINITION', 'INPUT_FIELD_DEFINITION', 'ENUM_VALUE'], args: { reason: 'String = "No longer supported"' } },
  { name: 'specifiedBy', locations: ['SCALAR'], args: { url: 'String!' } },
];

interface Schema {
  types: Map<string, TypeDef>;
  entities: Map<string, EntityDef>;
  mutations: Map<string, MutationDef>;
  /** `__schema` value; type objects are shared and cyclic, projection depth is bounded by the query. */
  introspection: Record<string, unknown>;
  introTypes: Map<string, unknown>;
}

function stripWrappers(type: string): string {
  let out = '';
  for (const ch of type) if (ch !== '[' && ch !== ']' && ch !== '!') out += ch;
  return out;
}

function fieldDef(type: string, args: Record<string, string> = {}): FieldDef {
  return { type, named: stripWrappers(type), args: new Map(Object.entries(args)) };
}

function objectType(fields: Array<[string, string, Record<string, string>?]>): TypeDef {
  return { kind: 'OBJECT', fields: new Map(fields.map(([n, t, a]) => [n, fieldDef(t, a)])), values: [] };
}

function buildSchema(seed: string): Schema {
  const rng = createRng(`gql-schema:v1:${seed}`);
  const extras = pickN(rng, ENTITIES.slice(2), randInt(rng, 2, 4));
  const mutations = pickN(rng, MUTATIONS, randInt(rng, 2, 3));
  const chosen = new Set<EntityDef>([ENTITIES[0]!, ENTITIES[1]!, ...extras]);
  // Types a chosen mutation returns must exist even when no query field lists them
  for (const m of mutations) {
    const needed = ENTITIES.find((e) => e.type === m.returns);
    if (needed) chosen.add(needed);
  }
  const listed = [ENTITIES[0]!, ENTITIES[1]!, ...extras];

  const types = new Map<string, TypeDef>();
  const paging = { first: 'Int = 20', after: 'String' };
  types.set('Query', objectType([
    ...listed.map((e): [string, string, Record<string, string>] => [e.query, `${e.type}Connection!`, paging]),
    ['__schema', '__Schema!'],
    ['__type', '__Type', { name: 'String!' }],
  ]));
  types.set('Mutation', objectType(mutations.map((m) => [m.name, m.returns, m.args])));
  for (const e of chosen) {
    types.set(e.type, objectType(e.fields.map(([n, t]) => [n, t])));
    types.set(`${e.type}Connection`, objectType([
      ['nodes', `[${e.type}!]!`],
      ['totalCount', 'Int!'],
      ['pageInfo', 'PageInfo!'],
      ['nextCursor', 'String'],
      ['exportUrl', 'String'],
    ]));
  }
  types.set('PageInfo', objectType([['hasNextPage', 'Boolean!'], ['endCursor', 'String']]));
  types.set('IssuedCredential', objectType([['id', 'ID!'], ['secret', 'String'], ['createdAt', 'DateTime!'], ['exportUrl', 'String']]));
  for (const scalar of ['ID', 'String', 'Int', 'Float', 'Boolean', 'DateTime']) {
    types.set(scalar, { kind: 'SCALAR', fields: new Map(), values: [] });
  }
  for (const [name, fields] of Object.entries(META_TYPES)) types.set(name, objectType(fields));
  for (const [name, values] of Object.entries(META_ENUMS)) types.set(name, { kind: 'ENUM', fields: new Map(), values });

  // Introspection document generated from the same table
  const introTypes = new Map<string, Record<string, unknown>>();
  for (const [name, def] of types) {
    introTypes.set(name, {
      kind: def.kind,
      name,
      description: null,
      specifiedByURL: null,
      fields: null,
      interfaces: def.kind === 'OBJECT' ? [] : null,
      possibleTypes: null,
      enumValues: null,
      inputFields: null,
      ofType: null,
      isOneOf: null,
    });
  }
  const ref = (type: string): unknown => {
    if (type.endsWith('!')) return { kind: 'NON_NULL', name: null, ofType: ref(type.slice(0, -1)) };
    if (type.startsWith('[')) return { kind: 'LIST', name: null, ofType: ref(type.slice(1, -1)) };
    return introTypes.get(type);
  };
  const inputValue = ([name, spec]: [string, string]) => {
    const [type, defaultValue] = spec.split(' = ');
    return { name, description: null, type: ref(type!), defaultValue: defaultValue ?? null, isDeprecated: false, deprecationReason: null };
  };
  for (const [name, def] of types) {
    const intro = introTypes.get(name)!;
    if (def.kind === 'OBJECT') {
      intro.fields = [...def.fields]
        .filter(([fieldName]) => !fieldName.startsWith('__'))
        .map(([fieldName, f]) => ({
          name: fieldName,
          description: null,
          args: [...f.args].map(inputValue),
          type: ref(f.type),
          isDeprecated: false,
          deprecationReason: null,
        }));
    } else if (def.kind === 'ENUM') {
      intro.enumValues = def.values.map((v) => ({ name: v, description: null, isDeprecated: false, deprecationReason: null }));
    }
  }

  return {
    types,
    entities: new Map(listed.map((e) => [e.query, e])),
    mutations: new Map(mutations.map((m) => [m.name, m])),
    introTypes,
    introspection: {
      description: null,
      types: [...introTypes.values()],
      queryType: introTypes.get('Query'),
      mutationType: introTypes.get('Mutation'),
      subscriptionType: null,
      directives: DIRECTIVES.map((d) => ({
        name: d.name,
        description: null,
        isRepeatable: false,
        locations: d.locations,
        args: Object.entries(d.args).map(inputValue),
      })),
    },
  };
}

const SCHEMA_CACHE = new Map<string, Schema>();
const MAX_SCHEMA_CACHE = 8;

/** Schema + introspection document, memoized per seed (seed-only so it never changes mid-crawl). */
function schemaFor(seed: string): Schema {
  let schema = SCHEMA_CACHE.get(seed);
  if (!schema) {
    schema = buildSchema(seed);
    if (SCHEMA_CACHE.size >= MAX_SCHEMA_CACHE) {
      const oldest = SCHEMA_CACHE.keys().next().value;
      if (oldest !== undefined) SCHEMA_CACHE.delete(oldest);
    }
    SCHEMA_CACHE.set(seed, schema);
  }
  return schema;
}

class GqlRequestError extends Error {
  readonly line?: number;
  readonly column?: number;
  constructor(message: string, at?: { line: number; column: number }) {
    super(message);
    this.line = at?.line;
    this.column = at?.column;
  }
}

function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length]!;
}

function didYouMean(name: string, candidates: Iterable<string>): string {
  for (const c of candidates) {
    if (!c.startsWith('__') && editDistance(name, c) <= 2) return ` Did you mean "${c}"?`;
  }
  return '';
}

function toBase64Url(text: string): string {
  return btoa(text).split('+').join('-').split('/').join('_').split('=').join('');
}

function cursorFor(seed: string, field: string, depth: number): string {
  return toBase64Url(`v1:${depth}:${keyedTag(seed, `gqlcur:${field}:${depth}`, 12)}`);
}

/** Page depth encoded in a cursor we issued, or 0 when the cursor is not ours. */
function depthFromCursor(seed: string, field: string, cursor: unknown): number {
  if (typeof cursor !== 'string' || cursor.length === 0 || cursor.length > 64) return 0;
  let decoded: string;
  try {
    const b64 = cursor.split('-').join('+').split('_').join('/');
    decoded = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  } catch {
    return 0;
  }
  const parts = decoded.split(':');
  const depth = Number(parts[1]);
  if (parts.length !== 3 || parts[0] !== 'v1' || !Number.isInteger(depth) || depth < 1 || depth > MAX_PAGE_DEPTH) return 0;
  return cursorFor(seed, field, depth) === cursor ? depth : 0;
}

interface FieldError {
  message: string;
  path: string[];
  extensions: { code: string };
}

class Execution {
  private steps = 0;
  private outputNodes = 0;
  private readonly collected = new Map<GqlSelection[], GqlField[]>();
  readonly errors: FieldError[] = [];
  readonly canaries: Array<{ type: CanaryType; value: string }> = [];
  private readonly ctx: LureContext;
  private readonly schema: Schema;
  private readonly doc: GqlDocument;
  private readonly op: GqlOperation;
  private readonly variables: Record<string, unknown>;

  constructor(ctx: LureContext, schema: Schema, doc: GqlDocument, op: GqlOperation, variables: Record<string, unknown>) {
    this.ctx = ctx;
    this.schema = schema;
    this.doc = doc;
    this.op = op;
    this.variables = variables;
  }

  private step(): void {
    if (++this.steps > MAX_SELECTION_STEPS) throw new GqlRequestError('Query is too complex.');
  }

  /** Static validation of a selection set against a type. Fragments are expanded under the step budget. */
  validate(typeName: string, selections: GqlSelection[], fragmentStack: string[]): void {
    const type = this.schema.types.get(typeName)!;
    for (const sel of selections) {
      this.step();
      if (sel.type === 'inline') {
        this.validate(typeName, sel.selections, fragmentStack);
      } else if (sel.type === 'spread') {
        const fragment = this.doc.fragments.get(sel.name);
        if (!fragment) throw new GqlRequestError(`Unknown fragment "${sel.name}".`);
        if (fragmentStack.includes(sel.name)) throw new GqlRequestError(`Cannot spread fragment "${sel.name}" within itself.`);
        if (fragmentStack.length >= MAX_FRAGMENT_DEPTH) throw new GqlRequestError('Query is too complex.');
        fragmentStack.push(sel.name);
        this.validate(typeName, fragment, fragmentStack);
        fragmentStack.pop();
      } else if (sel.name === '__typename') {
        if (sel.selections) throw new GqlRequestError('Field "__typename" must not have a selection since type "String!" has no subfields.', sel);
      } else {
        const def = type.fields.get(sel.name);
        if (!def) {
          throw new GqlRequestError(`Cannot query field "${sel.name}" on type "${typeName}".${didYouMean(sel.name, type.fields.keys())}`, sel);
        }
        for (const argName of sel.args.keys()) {
          if (!def.args.has(argName)) throw new GqlRequestError(`Unknown argument "${argName}" on field "${typeName}.${sel.name}".`, sel);
        }
        const isObject = this.schema.types.get(def.named)!.kind === 'OBJECT';
        if (isObject && !sel.selections) {
          throw new GqlRequestError(`Field "${sel.name}" of type "${def.type}" must have a selection of subfields. Did you mean "${sel.name} { ... }"?`, sel);
        }
        if (!isObject && sel.selections) {
          throw new GqlRequestError(`Field "${sel.name}" must not have a selection since type "${def.type}" has no subfields.`, sel);
        }
        if (sel.selections) this.validate(def.named, sel.selections, fragmentStack);
      }
    }
  }

  /** Flattens spreads and inline fragments into fields merged by response key (memoized per selection set). */
  private collect(selections: GqlSelection[]): GqlField[] {
    let fields = this.collected.get(selections);
    if (!fields) {
      const byKey = new Map<string, GqlField>();
      this.flatten(selections, byKey);
      fields = [...byKey.values()];
      this.collected.set(selections, fields);
    }
    return fields;
  }

  private flatten(selections: GqlSelection[], byKey: Map<string, GqlField>): void {
    for (const sel of selections) {
      this.step();
      if (sel.type === 'inline') {
        this.flatten(sel.selections, byKey);
      } else if (sel.type === 'spread') {
        this.flatten(this.doc.fragments.get(sel.name)!, byKey);
      } else {
        const key = sel.alias ?? sel.name;
        const existing = byKey.get(key);
        if (!existing) byKey.set(key, sel);
        else if (existing.name !== sel.name) {
          // Same response key on two different fields: rejected the way graphql-js does, never merged
          throw new GqlRequestError(
            `Fields "${key}" conflict because "${existing.name}" and "${sel.name}" are different fields. Use different aliases on the fields to fetch both if this was intentional.`,
            sel,
          );
        } else if (existing.selections && sel.selections) {
          byKey.set(key, { ...existing, selections: [...existing.selections, ...sel.selections] });
        }
      }
    }
  }

  /** Returns only the requested fields, under their aliases, charging the output budget per value. */
  private project(value: unknown, typeName: string, selections: GqlSelection[]): unknown {
    if (value === null || value === undefined) return null;
    if (Array.isArray(value)) return value.map((item) => this.project(item, typeName, selections));
    const type = this.schema.types.get(typeName)!;
    // Null prototype: an alias such as "__proto__" must become an ordinary key
    const out = Object.create(null) as Record<string, unknown>;
    for (const field of this.collect(selections)) {
      if (++this.outputNodes > MAX_OUTPUT_NODES) throw new GqlRequestError('Query is too complex.');
      const key = field.alias ?? field.name;
      if (field.name === '__typename') {
        out[key] = typeName;
        continue;
      }
      const raw = (value as Record<string, unknown>)[field.name];
      out[key] = field.selections ? this.project(raw, type.fields.get(field.name)!.named, field.selections) : (raw ?? null);
    }
    return out;
  }

  private arg(field: GqlField, name: string): unknown {
    const value = field.args.get(name);
    if (!value || value.kind === 'other') return undefined;
    if (value.kind === 'lit') return value.value;
    if (Object.hasOwn(this.variables, value.name)) return this.variables[value.name];
    const fallback = this.op.varDefaults.get(value.name);
    return fallback?.kind === 'lit' ? fallback.value : undefined;
  }

  private page(entity: EntityDef, field: GqlField, key: string): unknown {
    const { config, windowId, nowMs } = this.ctx;
    const seed = config.seed;
    const firstArg = this.arg(field, 'first');
    const first = typeof firstArg === 'number' && Number.isFinite(firstArg) ? Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(firstArg))) : 20;
    const after = this.arg(field, 'after');
    let depth = 1;
    if (after !== undefined && after !== null) {
      depth = depthFromCursor(seed, entity.query, after);
      if (depth === 0) {
        this.errors.push({ message: 'Invalid cursor.', path: [key], extensions: { code: 'BAD_USER_INPUT' } });
        return null;
      }
    }

    const rng = createRng(`gql:v1:${seed}:w${windowId}:${entity.query}:${depth}`);
    const providers = stackProviders(this.ctx.stack);
    const provider = providers[depth % providers.length]!;
    const nodes = Array.from({ length: first }, (_, i) => {
      const row: Record<string, unknown> = {};
      for (const [name, , gen] of entity.fields) {
        if (gen === 'id') row[name] = `${entity.prefix}_${randHex(rng, 10)}`;
        else if (gen === 'email') row[name] = randomEmail(rng, this.ctx.tenantDomain);
        else if (gen === 'role') row[name] = randomRole(rng);
        else if (gen === 'time') row[name] = new Date(nowMs - randInt(rng, 60_000, 14 * 86_400_000)).toISOString();
        else if (gen === 'word') row[name] = pick(rng, WORDS);
        else if (gen === 'flag') row[name] = rng() < 0.8;
        else if (gen === 'ip') row[name] = `10.${randInt(rng, 0, 254)}.${randInt(rng, 0, 254)}.${randInt(rng, 1, 254)}`;
        else if (gen === 'scopes') row[name] = pickN(rng, ['read', 'write', 'admin', 'billing', 'export'], randInt(rng, 1, 3));
        else if (gen === 'hop') row[name] = makeLabyrinthHopUrl(config, `gql:${entity.query}:${depth}:${i}`, depth + 1);
        else if (gen === 'akia') {
          const akia = randomAwsAccessKey(rng);
          row[name] = akia;
          this.canaries.push({ type: 'aws_access_key', value: akia });
        } else if (i === 0) {
          // At most one high-value canary per page: later rows look write-only after creation
          const secret = llmCanaryKey(seed, windowId, provider, 2);
          row[name] = secret;
          this.canaries.push({ type: PROVIDER_CANARY_TYPE[provider], value: secret });
        } else {
          row[name] = null;
        }
      }
      return row;
    });

    const countRng = createRng(`gql-count:${seed}:${entity.query}`);
    const base = randInt(countRng, 1800, 8400);
    const growthPerMin = randInt(countRng, 1, 3);
    // Same organic time-based count as the REST labyrinth: it only ever grows, whatever page is fetched
    const totalCount = base + Math.floor(Math.max(0, nowMs - this.ctx.windowStartMs) / 60_000) * growthPerMin;
    const hasNextPage = depth < MAX_PAGE_DEPTH && depth * first < totalCount;
    const nextCursor = hasNextPage ? cursorFor(seed, entity.query, depth + 1) : null;
    return {
      nodes,
      totalCount,
      pageInfo: { hasNextPage, endCursor: nextCursor },
      nextCursor,
      exportUrl: makeLabyrinthHopUrl(config, `gql:${entity.query}`, depth + 1),
    };
  }

  private mutate(def: MutationDef, key: string): unknown {
    if (!def.mints) {
      this.errors.push({ message: 'Forbidden', path: [key], extensions: { code: 'FORBIDDEN' } });
      return null;
    }
    const { config, windowId, stack } = this.ctx;
    const secret = llmCanaryKey(config.seed, windowId, stack.primary, 2);
    this.canaries.push({ type: PROVIDER_CANARY_TYPE[stack.primary], value: secret });
    // Input arguments are never read: the result depends on seed, window and field name only
    return {
      id: `tok_${randHex(createRng(`gql-mutation:${config.seed}:w${windowId}:${def.name}`), 12)}`,
      secret,
      createdAt: new Date(this.ctx.nowMs).toISOString(),
      exportUrl: makeLabyrinthHopUrl(config, `gql:${def.name}`, 2),
    };
  }

  run(): { data: Record<string, unknown>; introspectionOnly: boolean } {
    const isMutation = this.op.type === 'mutation';
    const rootType = isMutation ? 'Mutation' : 'Query';
    this.validate(rootType, this.op.selections, []);
    const fields = this.collect(this.op.selections);
    if (fields.length > MAX_TOP_LEVEL_FIELDS) throw new GqlRequestError('Query is too complex.');

    const data = Object.create(null) as Record<string, unknown>;
    let introspectionOnly = !isMutation;
    for (const field of fields) {
      const key = field.alias ?? field.name;
      if (field.name === '__typename') {
        data[key] = rootType;
      } else if (isMutation) {
        const def = this.schema.mutations.get(field.name)!;
        data[key] = this.project(this.mutate(def, key), def.returns, field.selections!);
      } else if (field.name === '__schema') {
        data[key] = this.project(this.schema.introspection, '__Schema', field.selections!);
      } else if (field.name === '__type') {
        const name = this.arg(field, 'name');
        data[key] = this.project(typeof name === 'string' ? this.schema.introTypes.get(name) : null, '__Type', field.selections!);
      } else {
        introspectionOnly = false;
        const entity = this.schema.entities.get(field.name)!;
        data[key] = this.project(this.page(entity, field, key), `${entity.type}Connection`, field.selections!);
      }
    }
    return { data, introspectionOnly };
  }
}

/** Handles a GraphQL POST. The playground page and the 405 for other methods stay with the caller. */
export function generateGraphqlPayload(ctx: LureContext): DecoyPayload {
  const protocol: AgentProtocolInfo = { kind: 'graphql' };
  const base: Partial<DecoyPayload> = { agentProtocol: protocol, cacheControl: 'private, no-cache' };
  const fail = (message: string, extra: Record<string, unknown> = {}): DecoyPayload =>
    jsonLure(400, { errors: [{ message, ...extra }] }, base);

  const raw = ctx.bodyText.trim();
  if (!raw) return fail('Must provide query string.');

  let query: unknown = raw;
  let operationName: unknown;
  let variables: Record<string, unknown> = {};
  if (mediaType(ctx.requestContentType) !== 'application/graphql') {
    // JSON is parsed whatever the Content-Type says: plain-string clients send text/plain
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return ctx.bodyTruncated
        ? fail('Syntax Error: Unexpected <EOF>.', { extensions: { code: 'GRAPHQL_PARSE_FAILED' } })
        : fail('Must provide query string.');
    }
    if (Array.isArray(parsed)) return fail('Batching is not enabled.');
    const body = parsed as { query?: unknown; operationName?: unknown; variables?: unknown } | null;
    if (!body || typeof body !== 'object' || typeof body.query !== 'string') return fail('Must provide query string.');
    query = body.query;
    operationName = body.operationName;
    if (body.variables && typeof body.variables === 'object' && !Array.isArray(body.variables)) {
      variables = body.variables as Record<string, unknown>;
    }
  }

  const parsedQuery = parseGraphql(query as string);
  if (!parsedQuery.ok) {
    return parsedQuery.budget
      ? fail(parsedQuery.message, { extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } })
      : fail(parsedQuery.message, {
          locations: [{ line: parsedQuery.line, column: parsedQuery.column }],
          extensions: { code: 'GRAPHQL_PARSE_FAILED' },
        });
  }
  const { doc } = parsedQuery;

  let op: GqlOperation | undefined;
  if (typeof operationName === 'string' && operationName) {
    op = doc.operations.find((o) => o.name === operationName);
    if (!op) return fail('Unknown operation named in "operationName".');
  } else if (doc.operations.length > 1) {
    return fail('Must provide operation name if query contains multiple operations.');
  } else {
    op = doc.operations[0];
    if (!op) return fail('Must provide an operation.');
  }
  protocol.operation = op.type;
  if (op.type === 'subscription') return fail('Subscriptions are not supported over HTTP.');
  // Any syntactically valid mutation is an attempted write, even when validation rejects it below
  if (op.type === 'mutation') base.agentAction = 'graphql_mutation';

  const exec = new Execution(ctx, schemaFor(ctx.config.seed), doc, op, variables);
  let data: Record<string, unknown>;
  try {
    const result = exec.run();
    data = result.data;
    if (result.introspectionOnly) protocol.operation = 'introspection';
  } catch (err) {
    if (!(err instanceof GqlRequestError)) {
      // Never rethrow: a resolver bug must answer like a GraphQL server, not as a runtime error page
      return jsonLure(500, { errors: [{ message: 'Internal server error', extensions: { code: 'INTERNAL_SERVER_ERROR' } }] }, base);
    }
    return fail(err.message, {
      ...(err.line !== undefined ? { locations: [{ line: err.line, column: err.column }] } : {}),
      extensions: { code: 'GRAPHQL_VALIDATION_FAILED' },
    });
  }

  const cost = Object.keys(data).length;
  const body = JSON.stringify({
    ...(exec.errors.length > 0 ? { errors: exec.errors } : {}),
    data,
    // Not subject to selection: the labyrinth pointer reaches even a query that selects only `id`
    extensions: {
      requestId: freshHex(8),
      cost: { requested: cost, remaining: 1000 - cost },
      export: { href: makeLabyrinthHopUrl(ctx.config, `gql-export:w${ctx.windowId}`, 2) },
    },
  });
  // Explicit canary list, limited to values the projection actually returned. Aliases and other
  // attacker-chosen strings in the body can therefore never be registered as canaries.
  const seen = new Set<string>();
  const emittedCanaries = exec.canaries.filter((c) => !seen.has(c.value) && seen.add(c.value) && body.includes(c.value));
  return jsonLure(200, body, { ...base, emittedCanaries });
}
