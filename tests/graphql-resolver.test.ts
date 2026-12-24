import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DEFAULT_CONFIG } from '../src/core/types.ts';
import type { TarpitConfig, TarpitEvent } from '../src/core/types.ts';
import { buildDecoyCatalog, isValidLabyrinthHop } from '../src/core/path-generator.ts';
import { generateDecoyPayload } from '../src/core/decoy-responses.ts';
import type { DecoyPayload } from '../src/core/decoy-responses.ts';
import { GQL_LIMITS, parseGraphql } from '../src/core/graphql-parser.ts';
import { createRng, randInt } from '../src/core/prng.ts';
import { TarpitEngine } from '../src/core/tarpit-engine.ts';

const BASE = 'https://shop.example.com';
const T0 = Date.UTC(2026, 11, 23, 12, 0, 0);

function makeConfig(overrides: Partial<TarpitConfig> = {}): TarpitConfig {
  return { ...DEFAULT_CONFIG, seed: 'graphql-resolver-seed', baseTtfbMs: 0, dripDelayMs: 0, dripChunks: 1, ...overrides };
}

type Json = Record<string, any>;

interface GqlResult {
  payload: DecoyPayload;
  json: Json;
}

function gqlDecoy(cfg: TarpitConfig) {
  const catalog = buildDecoyCatalog(cfg, T0);
  return {
    catalog,
    decoy:
      catalog.decoys.find((d) => d.category === 'graphql_internal' && !d.path.includes('playground')) ??
      catalog.decoys.find((d) => d.category === 'graphql_internal')!,
  };
}

/** Runs one GraphQL POST straight through the payload generator (no engine, no timing). */
function run(cfg: TarpitConfig, body: unknown, opts: { contentType?: string; nowMs?: number; truncated?: boolean } = {}): GqlResult {
  const { catalog, decoy } = gqlDecoy(cfg);
  const payload = generateDecoyPayload(cfg, decoy, new URL(decoy.path, BASE), 'POST', {
    bodyText: typeof body === 'string' ? body : JSON.stringify(body),
    bodyTruncated: opts.truncated,
    requestContentType: opts.contentType ?? 'application/json',
    nowMs: opts.nowMs ?? T0,
    windowId: catalog.windowId,
    requestHost: 'shop.example.com',
  });
  return { payload, json: JSON.parse(payload.body) as Json };
}

const q = (cfg: TarpitConfig, query: string, extra: Json = {}, opts = {}) => run(cfg, { query, ...extra }, opts);

/** First seed (from a fixed list of candidates) whose schema satisfies the predicate. */
function seedWhere(pred: (queryFields: string[], mutationFields: string[]) => boolean): TarpitConfig {
  for (let i = 0; i < 400; i++) {
    const cfg = makeConfig({ seed: `gql-schema-probe-${i}` });
    const { json } = q(cfg, '{ q: __type(name: "Query") { fields { name } } m: __type(name: "Mutation") { fields { name } } }');
    const names = (t: Json) => (t.fields as Array<{ name: string }>).map((f) => f.name);
    if (pred(names(json.data.q), names(json.data.m))) return cfg;
  }
  throw new Error('no seed matched');
}

/** graphql-js getIntrospectionQuery() default text. */
const INTROSPECTION_QUERY = `
  query IntrospectionQuery {
    __schema {
      queryType { name kind }
      mutationType { name kind }
      subscriptionType { name kind }
      types { ...FullType }
      directives { name description locations args { ...InputValue } }
    }
  }
  fragment FullType on __Type {
    kind name description
    fields(includeDeprecated: true) {
      name description
      args { ...InputValue }
      type { ...TypeRef }
      isDeprecated deprecationReason
    }
    inputFields { ...InputValue }
    interfaces { ...TypeRef }
    enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
    possibleTypes { ...TypeRef }
  }
  fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue }
  fragment TypeRef on __Type {
    kind name
    ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name
      ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } } }
  }
`;

describe('GraphQL resolver: schema, introspection and projection', () => {
  const cfg = makeConfig();

  it('keeps the pre-v2 introspection shapes working and returns exactly the requested projection', () => {
    const types = q(cfg, '{ __schema { types { name } } }');
    assert.equal(types.payload.status, 200);
    assert.ok(types.json.data.__schema.types.length >= 2);
    assert.deepEqual(Object.keys(types.json.data.__schema), ['types']);

    const qt = q(cfg, '{ __schema { queryType { name } } }');
    assert.deepEqual(qt.json.data, { __schema: { queryType: { name: 'Query' } } });
    assert.equal(qt.payload.agentProtocol?.operation, 'introspection');
  });

  it('returns introspection ONLY when requested: a data query has rows and no __schema', () => {
    const res = q(cfg, '{ accounts { nodes { id email } } }');
    assert.equal(res.payload.status, 200);
    assert.deepEqual(Object.keys(res.json.data), ['accounts']);
    assert.equal(res.payload.body.includes('__schema'), false);
    const nodes = res.json.data.accounts.nodes as Json[];
    assert.equal(nodes.length, 20, 'default page size');
    for (const n of nodes) {
      assert.deepEqual(Object.keys(n), ['id', 'email']);
      assert.match(n.id, /^acc_[0-9a-f]{10}$/);
      assert.match(n.email, /@/);
    }
    assert.equal(res.payload.agentProtocol?.operation, 'query');
    assert.equal(res.payload.agentAction, undefined);
  });

  it('resolves __type(name:) and returns null for an unknown type', () => {
    const res = q(cfg, '{ a: __type(name: "Account") { kind name fields { name type { kind name ofType { name } } } } b: __type(name: "Nope") { name } }');
    assert.equal(res.json.data.a.kind, 'OBJECT');
    const fields = res.json.data.a.fields as Json[];
    assert.deepEqual(fields.map((f) => f.name), ['id', 'email', 'role', 'createdAt', 'apiKeyId']);
    assert.deepEqual(fields[0]!.type, { kind: 'NON_NULL', name: null, ofType: { name: 'ID' } });
    assert.equal(res.json.data.b, null);
    // Variables work for __type too
    const viaVar = q(cfg, 'query T($n: String!) { __type(name: $n) { name } }', { variables: { n: 'AuditEntry' } });
    assert.equal(viaVar.json.data.__type.name, 'AuditEntry');
  });

  it('answers the full standard introspection query with a document a client schema can be built from', () => {
    const res = q(cfg, INTROSPECTION_QUERY, { operationName: 'IntrospectionQuery' });
    assert.equal(res.payload.status, 200, res.payload.body.slice(0, 300));
    const schema = res.json.data.__schema as Json;
    assert.deepEqual(schema.queryType, { name: 'Query', kind: 'OBJECT' });
    assert.deepEqual(schema.mutationType, { name: 'Mutation', kind: 'OBJECT' });
    assert.equal(schema.subscriptionType, null);

    const types = schema.types as Json[];
    const byName = new Map(types.map((t) => [t.name as string, t]));
    assert.equal(byName.size, types.length, 'type names are unique');
    for (const required of ['Query', 'Mutation', 'Account', 'AuditEntry', 'AccountConnection', 'PageInfo', 'ID', 'String', 'Int', 'Float', 'Boolean', '__Schema', '__Type', '__Field', '__InputValue', '__EnumValue', '__Directive', '__TypeKind', '__DirectiveLocation']) {
      assert.ok(byName.has(required), `missing type ${required}`);
    }
    // Every key buildClientSchema reads is present on every type
    const leafName = (ref: Json): string => (ref.ofType ? leafName(ref.ofType) : ref.name);
    for (const t of types) {
      for (const key of ['kind', 'name', 'description', 'fields', 'inputFields', 'interfaces', 'enumValues', 'possibleTypes']) {
        assert.ok(key in t, `${t.name}.${key}`);
      }
      if (t.kind === 'OBJECT') {
        assert.ok(Array.isArray(t.interfaces));
        assert.ok(t.fields.length > 0);
        for (const f of t.fields as Json[]) {
          assert.equal(typeof f.name, 'string');
          assert.ok(Array.isArray(f.args));
          assert.equal(f.isDeprecated, false);
          assert.ok(byName.has(leafName(f.type)), `${t.name}.${f.name} -> ${leafName(f.type)}`);
          assert.equal(f.name.startsWith('__'), false, 'meta fields are not listed');
          for (const a of f.args as Json[]) assert.ok(byName.has(leafName(a.type)));
        }
      } else {
        assert.equal(t.fields, null);
      }
      if (t.kind === 'ENUM') assert.ok(t.enumValues.length > 0);
    }
    const accounts = (byName.get('Query')!.fields as Json[]).find((f) => f.name === 'accounts')!;
    assert.deepEqual((accounts.args as Json[]).map((a) => [a.name, a.defaultValue]), [['first', '20'], ['after', null]]);
    assert.deepEqual((schema.directives as Json[]).map((d) => d.name), ['include', 'skip', 'deprecated', 'specifiedBy']);
    assert.ok((schema.directives as Json[]).every((d) => d.locations.length > 0 && Array.isArray(d.args)));

    // Deterministic per seed (memoized): a second call differs only in the fresh request id
    const again = q(cfg, INTROSPECTION_QUERY);
    assert.deepEqual(again.json.data, res.json.data);
    assert.notEqual(again.json.extensions.requestId, res.json.extensions.requestId);
    // Seed-flavoured: another deployment exposes a different schema
    const other = q(makeConfig({ seed: 'another-tenant' }), INTROSPECTION_QUERY);
    assert.notDeepEqual(other.json.data, res.json.data);
  });

  it('supports nested __typename on every object type (Apollo / urql / Relay style)', () => {
    const res = q(
      cfg,
      `query Accounts { __typename accounts(first: 2) { __typename nodes { __typename id } pageInfo { __typename hasNextPage } }
        __schema { __typename queryType { __typename name } } }`,
    );
    assert.equal(res.payload.status, 200, res.payload.body);
    const d = res.json.data;
    assert.equal(d.__typename, 'Query');
    assert.equal(d.accounts.__typename, 'AccountConnection');
    assert.deepEqual(d.accounts.nodes.map((n: Json) => n.__typename), ['Account', 'Account']);
    assert.equal(d.accounts.pageInfo.__typename, 'PageInfo');
    assert.equal(d.__schema.__typename, '__Schema');
    assert.equal(d.__schema.queryType.__typename, '__Type');
  });

  it('handles aliases, fragments, inline fragments, variables, directives and operationName', () => {
    const doc = `
      query First($n: Int = 3, $after: String, $flag: Boolean! = true) @cached(ttl: 5) {
        people: accounts(first: $n, after: $after) { ...Conn }
      }
      query Second { auditEntries(first: 1) { nodes { id ... on AuditEntry { action who: actor @include(if: $flag) } } } }
      fragment Conn on AccountConnection { total: totalCount nodes { ...Row } nodes { role } }
      fragment Row on Account { id @skip(if: false) mail: email }
    `;
    const first = q(cfg, doc, { operationName: 'First' });
    assert.equal(first.payload.status, 200, first.payload.body);
    assert.deepEqual(Object.keys(first.json.data), ['people']);
    assert.equal(first.json.data.people.nodes.length, 3, 'variable default applies');
    assert.deepEqual(Object.keys(first.json.data.people.nodes[0]), ['id', 'mail', 'role'], 'same-key selections are merged');
    assert.equal(typeof first.json.data.people.total, 'number');

    const overridden = q(cfg, doc, { operationName: 'First', variables: { n: 5 } });
    assert.equal(overridden.json.data.people.nodes.length, 5);

    const second = q(cfg, doc, { operationName: 'Second' });
    assert.deepEqual(Object.keys(second.json.data.auditEntries.nodes[0]), ['id', 'action', 'who']);

    assert.equal(q(cfg, doc).json.errors[0].message, 'Must provide operation name if query contains multiple operations.');
    assert.match(q(cfg, doc, { operationName: 'Third' }).json.errors[0].message, /Unknown operation/);

    // application/graphql: the body is the query itself
    const raw = run(cfg, '{ accounts(first: 1) { totalCount } }', { contentType: 'application/graphql; charset=utf-8' });
    assert.equal(raw.payload.status, 200);
    assert.equal(typeof raw.json.data.accounts.totalCount, 'number');
    // JSON is parsed whatever the Content-Type says (plain-string clients send text/plain)
    const plain = run(cfg, { query: '{ accounts(first: 1) { totalCount } }' }, { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(plain.payload.status, 200);
  });

  it('uses aliases as plain output keys, including "__proto__", without touching the canary list', () => {
    const res = q(cfg, '{ AKIAAAAAAAAAAAAAAAAA: accounts(first: 1) { nodes { id } } __proto__: accounts(first: 1) { totalCount } }');
    assert.equal(res.payload.status, 200, res.payload.body);
    assert.ok(res.payload.body.includes('"AKIAAAAAAAAAAAAAAAAA":'));
    assert.ok(res.payload.body.includes('"__proto__":{"totalCount"'));
    assert.deepEqual(res.payload.emittedCanaries, [], 'no canary-bearing field was selected');
  });
});

describe('GraphQL resolver: pagination, canaries and mutations', () => {
  const cfg = seedWhere((qf, mf) => qf.includes('apiTokens') && mf.includes('createApiToken') && mf.includes('inviteMember'));

  it('paginates by cursor with stable, non-overlapping pages and labyrinth pointers', () => {
    const ids = new Set<string>();
    let after: string | null = null;
    let lastTotal = 0;
    for (let page = 0; page < 5; page++) {
      const res = q(
        cfg,
        'query P($after: String) { accounts(first: 10, after: $after) { nodes { id } totalCount pageInfo { hasNextPage endCursor } nextCursor exportUrl } }',
        { variables: { after } },
        { nowMs: T0 + page * 90_000 },
      );
      assert.equal(res.payload.status, 200, res.payload.body);
      const conn = res.json.data.accounts as Json;
      for (const n of conn.nodes as Json[]) {
        assert.equal(ids.has(n.id), false, 'no duplicate ids across pages');
        ids.add(n.id);
      }
      assert.ok(conn.totalCount >= lastTotal, 'totalCount never shrinks');
      lastTotal = conn.totalCount;
      assert.equal(conn.pageInfo.hasNextPage, true);
      assert.equal(conn.nextCursor, conn.pageInfo.endCursor);
      assert.ok(isValidLabyrinthHop(cfg, new URL(conn.exportUrl, BASE)), conn.exportUrl);
      assert.ok(isValidLabyrinthHop(cfg, new URL(res.json.extensions.export.href, BASE)));
      after = conn.pageInfo.endCursor;
    }
    assert.equal(ids.size, 50);

    // Same cursor, same page
    const a = q(cfg, '{ accounts(first: 3) { nodes { id email } } }');
    const b = q(cfg, '{ accounts(first: 3) { nodes { id email } } }');
    assert.deepEqual(a.json.data, b.json.data);
  });

  it('rejects tampered cursors with a field error and clamps page size', () => {
    const good = q(cfg, '{ accounts { pageInfo { endCursor } } }').json.data.accounts.pageInfo.endCursor as string;
    for (const bad of [`${good}x`, 'not-a-cursor', '', '%%%', btoa('v1:999:aaaaaaaaaaaa'), btoa('v2:2:x'), 'A'.repeat(200)]) {
      const res = q(cfg, 'query($c: String) { accounts(after: $c) { nodes { id } } }', { variables: { c: bad } });
      assert.equal(res.payload.status, 200);
      assert.equal(res.json.data.accounts, null, bad);
      assert.deepEqual(res.json.errors, [{ message: 'Invalid cursor.', path: ['accounts'], extensions: { code: 'BAD_USER_INPUT' } }]);
    }
    // A cursor minted for one field is not valid for another
    assert.equal(q(cfg, `{ auditEntries(after: "${good}") { totalCount } }`).json.data.auditEntries, null);
    // Non-string cursor values are invalid too; an explicit null means "first page"
    assert.equal(q(cfg, '{ accounts(after: 7) { totalCount } }').json.data.accounts, null);
    assert.equal(q(cfg, '{ accounts(after: null) { nodes { id } } }').json.data.accounts.nodes.length, 20);

    assert.equal(q(cfg, '{ accounts(first: 100000) { nodes { id } } }').json.data.accounts.nodes.length, 50);
    assert.equal(q(cfg, '{ accounts(first: -5) { nodes { id } } }').json.data.accounts.nodes.length, 1);
    assert.equal(q(cfg, '{ accounts(first: "many") { nodes { id } } }').json.data.accounts.nodes.length, 20);
    assert.equal(q(cfg, '{ accounts(first: [1, 2]) { nodes { id } } }').json.data.accounts.nodes.length, 20);
    assert.equal(q(cfg, 'query($n: Int) { accounts(first: $n) { nodes { id } } }').json.data.accounts.nodes.length, 20, 'unset variable');
  });

  it('lists explicit canaries that are all present in the body, with at most one high-value key per page', () => {
    let after: string | null = null;
    const highValueSeen = new Set<string>();
    for (let page = 0; page < 100; page++) {
      const res = q(cfg, 'query($a: String) { apiTokens(first: 5, after: $a) { nodes { id secret apiKeyId scopes name createdAt } pageInfo { endCursor } } }', { variables: { a: after } });
      assert.equal(res.payload.status, 200, res.payload.body);
      const canaries = res.payload.emittedCanaries!;
      for (const c of canaries) assert.ok(res.payload.body.includes(c.value), 'explicit canary is in the body');
      const high = canaries.filter((c) => c.type !== 'aws_access_key');
      assert.equal(high.length, 1, 'exactly one high-value canary per page');
      highValueSeen.add(high[0]!.value);
      assert.equal(canaries.filter((c) => c.type === 'aws_access_key').length, 5);
      const nodes = res.json.data.apiTokens.nodes as Json[];
      assert.equal(nodes[0]!.secret, high[0]!.value);
      assert.ok(nodes.slice(1).every((n) => n.secret === null), 'other rows look write-only');
      assert.ok(Array.isArray(nodes[0]!.scopes));
      after = res.json.data.apiTokens.pageInfo.endCursor;
    }
    assert.ok(highValueSeen.size <= 4, 'bounded by the stack providers, however deep the crawl goes');

    // Canaries that were generated but not selected are not listed
    const idsOnly = q(cfg, '{ apiTokens(first: 5) { nodes { id } } }');
    assert.deepEqual(idsOnly.payload.emittedCanaries, []);
  });

  it('treats any valid mutation as an agent action: token minting "succeeds", others are Forbidden', () => {
    const minted = q(cfg, 'mutation Mint { createApiToken(name: "MARKER_NAME_123", scopes: ["admin"]) { __typename id secret createdAt exportUrl } }');
    assert.equal(minted.payload.status, 200, minted.payload.body);
    assert.equal(minted.payload.agentAction, 'graphql_mutation');
    assert.equal(minted.payload.agentProtocol?.operation, 'mutation');
    const cred = minted.json.data.createApiToken as Json;
    assert.equal(cred.__typename, 'IssuedCredential');
    assert.match(cred.id, /^tok_[0-9a-f]{12}$/);
    assert.deepEqual(minted.payload.emittedCanaries!.map((c) => c.value), [cred.secret]);
    assert.ok(isValidLabyrinthHop(cfg, new URL(cred.exportUrl, BASE)));
    assert.equal(minted.payload.body.includes('MARKER_NAME_123'), false, 'arguments are never reflected');

    const forbidden = q(cfg, 'mutation { inviteMember(email: "a@b.test", role: "admin") { id email } }');
    assert.equal(forbidden.payload.status, 200);
    assert.equal(forbidden.json.data.inviteMember, null);
    assert.deepEqual(forbidden.json.errors, [{ message: 'Forbidden', path: ['inviteMember'], extensions: { code: 'FORBIDDEN' } }]);
    assert.equal(forbidden.payload.agentAction, 'graphql_mutation');
    assert.equal(q(cfg, 'mutation { __typename }').json.data.__typename, 'Mutation');

    const unknown = q(cfg, 'mutation { createApiTokn(name: "x") { id } }');
    assert.equal(unknown.payload.status, 400);
    assert.equal(unknown.json.errors[0].message, 'Cannot query field "createApiTokn" on type "Mutation". Did you mean "createApiToken"?');
    assert.equal(unknown.payload.agentAction, 'graphql_mutation', 'an invalid mutation is still an attempted write');
  });

  it('engine: a mutation is critical on the first hit, registers its secret, and never rotates the epoch', async () => {
    const events: TarpitEvent[] = [];
    const engineCfg = { ...cfg, epochRefreshCooldownMin: 120 };
    const engine = new TarpitEngine(engineCfg, { onEvent: (e) => events.push(e) });
    const { decoy } = gqlDecoy(engineCfg);
    const res = await engine.handle(
      new Request(new URL(decoy.path, BASE), { method: 'POST', body: JSON.stringify({ query: 'mutation { createApiToken(name: "ci") { secret } }' }) }),
      { nowMs: T0, remoteAddress: '198.51.100.7' },
    );
    assert.equal(res.response!.status, 200);
    assert.equal(res.event!.severity, 'critical');
    assert.equal(res.event!.triggerReason, 'graphql_mutation_in_tarpit');
    assert.deepEqual(res.event!.agentProtocol, { kind: 'graphql', operation: 'mutation' });
    assert.ok(res.event!.aiAgentScore >= 45, 'agent-protocol bonus applied');
    assert.equal(engine.getEpoch(), 0, 'an unauthenticated mutation must not rotate every catalog path');

    const secret = ((await res.response!.json()) as Json).data.createApiToken.secret as string;
    const replay = await engine.handle(new Request(`${BASE}/real/api/orders`, { headers: { authorization: `Bearer ${secret}` } }), {
      nowMs: T0 + 1000,
      remoteAddress: '203.0.113.9',
    });
    assert.equal(replay.matched, false);
    const replayEvent = events.at(-1)!;
    assert.equal(replayEvent.triggerReason, 'canary_asset_replayed_by_agent');
    assert.equal(replayEvent.canaryReplays[0]!.originallyIssuedToIp, '198.51.100.7');

    // A reflected alias is never registered as a canary
    const alias = 'AKIAZZZZZZZZZZZZZZZZ';
    const poisoned = await engine.handle(
      new Request(new URL(decoy.path, BASE), { method: 'POST', body: JSON.stringify({ query: `{ ${alias}: accounts(first: 1) { nodes { id } } }` }) }),
      { nowMs: T0 + 2000, remoteAddress: '198.51.100.7' },
    );
    assert.ok((await poisoned.response!.text()).includes(`"${alias}"`));
    const before = events.length;
    const victim = await engine.handle(new Request(`${BASE}/real/page?ref=${alias}`), { nowMs: T0 + 3000, remoteAddress: '192.0.2.44' });
    assert.equal(victim.matched, false);
    assert.equal(events.length, before, 'a legitimate request carrying the alias raises nothing');
  });
});

describe('GraphQL resolver: request and validation errors', () => {
  const cfg = makeConfig();
  const message = (r: GqlResult) => r.json.errors[0].message as string;

  it('rejects malformed requests the way a GraphQL server does', () => {
    for (const body of ['', '   ', 'not json at all', '{"operationName":"X"}', '{"query":42}', '"just a string"', 'null', '123']) {
      const res = run(cfg, body);
      assert.equal(res.payload.status, 400, body);
      assert.equal(message(res), 'Must provide query string.');
      assert.deepEqual(res.payload.emittedCanaries, []);
    }
    assert.equal(message(run(cfg, [{ query: '{ accounts { totalCount } }' }])), 'Batching is not enabled.');
    const truncated = run(cfg, '{"query":"{ accounts { nodes { id', { truncated: true });
    assert.equal(truncated.payload.status, 400);
    assert.equal(truncated.json.errors[0].extensions.code, 'GRAPHQL_PARSE_FAILED');
    assert.equal(message(q(cfg, 'subscription { accounts { totalCount } }')), 'Subscriptions are not supported over HTTP.');
    assert.equal(message(q(cfg, 'fragment F on Account { id }')), 'Must provide an operation.');
  });

  it('reports syntax errors with line and column', () => {
    const res = q(cfg, '{\n  accounts {\n    nodes { id ]\n  }\n}');
    assert.equal(res.payload.status, 400);
    assert.equal(message(res), 'Syntax Error: Expected Name, found "]".');
    assert.deepEqual(res.json.errors[0].locations, [{ line: 3, column: 16 }]);
    assert.equal(res.json.errors[0].extensions.code, 'GRAPHQL_PARSE_FAILED');

    const cases: Array<[string, RegExp]> = [
      ['{ accounts { ', /Expected Name, found <EOF>/],
      ['{ }', /Expected Name, found "}"/],
      ['', /Must provide query string/],
      ['query', /Expected "\{", found <EOF>/],
      ['{ a: }', /Expected Name, found "}"/],
      ['{ accounts(first: ) { id } }', /Unexpected "\)"/],
      ['{ accounts(first: 1 { id } }', /Expected ":", found "\{"|Expected Name/],
      ['{ accounts(first: $) { id } }', /Expected Name/],
      ['{ accounts(first: [1, ) { id } }', /Unexpected "\)"/],
      ['{ accounts(first: {a: 1) { id } }', /Expected Name|Expected "}"/],
      ['query ($a Int) { accounts { totalCount } }', /Expected ":"/],
      ['query ($a: [Int) { accounts { totalCount } }', /Expected "]"/],
      ['fragment F Account { id }', /Expected "on"/],
      ['{ accounts } extra', /Unexpected Name "extra"/],
      ['{ accounts } "str"', /Unexpected String/],
      ['{ accounts } 12', /Unexpected Number "12"/],
      ['{ accounts(first: "abc) { id } }', /Unterminated string/],
      ['{ accounts(first: """abc) { id } }', /Unterminated string/],
      ['{ accounts(after: "bad \\q escape") { id } }', /Invalid character within String/],
      ['{ accounts .. }', /Unexpected character: "\."/],
      ['{ accounts ? }', /Unexpected character: "\?"/],
      ['{ accounts \u0001 }', /Unexpected character: U\+0001/],
      ['{ accounts(first: 1.2.3) { id } }', /Invalid number/],
      ['{ accounts(first: --) { id } }', /Invalid number/],
    ];
    for (const [query, pattern] of cases) {
      const r = run(cfg, query, { contentType: 'application/graphql' });
      assert.equal(r.payload.status, 400, query);
      assert.match(message(r), pattern, query);
    }
  });

  it('accepts the full literal grammar (block strings, comments, floats, enums, lists, objects, BOM)', () => {
    const res = run(
      cfg,
      '﻿# leading comment\nquery Q($x: [Int!]! = [1, 2], $o: Filter = {a: {b: [true, null, ENUM]}}) {\n' +
        '  accounts(first: 2, after: null) @tag(note: """block \\""" string\nline2""", ratio: -1.5e3) { nodes { id, email } }\n}',
      { contentType: 'application/graphql' },
    );
    assert.equal(res.payload.status, 200, res.payload.body);
    assert.equal(res.json.data.accounts.nodes.length, 2);
    const parsed = parseGraphql('{ a(s: "x\\n\\u0041") }');
    assert.ok(parsed.ok);
    if (parsed.ok) {
      const field = parsed.doc.operations[0]!.selections[0]!;
      assert.ok(field.type === 'field' && field.args.get('s')?.kind === 'lit');
    }
  });

  it('validates fields, arguments and selection shapes against the schema', () => {
    const unknown = q(cfg, '{ acounts { nodes { id } } }');
    assert.equal(unknown.payload.status, 400);
    assert.equal(message(unknown), 'Cannot query field "acounts" on type "Query". Did you mean "accounts"?');
    assert.deepEqual(unknown.json.errors[0].locations, [{ line: 1, column: 3 }]);
    assert.equal(unknown.json.errors[0].extensions.code, 'GRAPHQL_VALIDATION_FAILED');
    assert.equal(message(q(cfg, '{ zzzzzzzzzzzz { id } }')), 'Cannot query field "zzzzzzzzzzzz" on type "Query".');
    assert.match(message(q(cfg, '{ accounts { nodes { id passwordHash } } }')), /Cannot query field "passwordHash" on type "Account"/);
    assert.match(message(q(cfg, '{ accounts(limit: 5) { totalCount } }')), /Unknown argument "limit" on field "Query.accounts"/);
    assert.match(message(q(cfg, '{ accounts { nodes { id(x: 1) } } }')), /Unknown argument "x" on field "Account.id"/);
    assert.match(message(q(cfg, '{ accounts }')), /must have a selection of subfields/);
    assert.match(message(q(cfg, '{ accounts { totalCount { x } } }')), /must not have a selection since type "Int!" has no subfields/);
    assert.match(message(q(cfg, '{ accounts { __typename { x } } }')), /"__typename" must not have a selection/);
    assert.match(message(q(cfg, '{ accounts { ...Missing } }')), /Unknown fragment "Missing"/);
    assert.match(message(q(cfg, '{ accounts { nodes { __schema { types { name } } } } }')), /Cannot query field "__schema" on type "Account"/);
    assert.match(message(q(cfg, 'mutation { __schema { types { name } } }')), /Cannot query field "__schema" on type "Mutation"/);
    // Prototype members are not fields
    assert.match(message(q(cfg, '{ constructor { name } }')), /Cannot query field "constructor"/);
    assert.match(message(q(cfg, '{ accounts { nodes { toString } } }')), /Cannot query field "toString"/);
  });
});

describe('GraphQL resolver: fuzzing and DoS budgets', () => {
  const cfg = makeConfig();
  const raw = (query: string) => run(cfg, query, { contentType: 'application/graphql' });

  function assertWellFormed(res: GqlResult, label: string) {
    assert.ok(res.payload.status === 200 || res.payload.status === 400, label);
    assert.ok(res.json && (Array.isArray(res.json.errors) || res.json.data !== undefined), label);
    if (res.payload.status === 400) assert.equal(typeof res.json.errors[0].message, 'string');
  }

  /** Best-of-three timing so a GC pause cannot fail the build; the response itself is checked every time. */
  function timed(build: () => string): { res: GqlResult; ms: number } {
    let best = Infinity;
    let res!: GqlResult;
    for (let i = 0; i < 3; i++) {
      const query = build();
      const t0 = performance.now();
      res = raw(query);
      best = Math.min(best, performance.now() - t0);
    }
    return { res, ms: best };
  }

  it('defeats fragment doubling: the budget is charged during expansion (under 50 ms)', () => {
    // 24 fragments, each spreading the next one twice: 2^24 selections if expanded naively
    const fragments = Array.from({ length: 23 }, (_, i) => `fragment F${i} on Account { ...F${i + 1} ...F${i + 1} }`).join('\n');
    const bomb = `{ accounts { nodes { ...F0 } } }\n${fragments}\nfragment F23 on Account { id }`;
    raw(bomb); // warm up
    const { res, ms } = timed(() => bomb);
    assert.equal(res.payload.status, 400);
    assert.equal(res.json.errors[0].message, 'Query is too complex.');
    assert.equal(res.json.errors[0].extensions.code, 'GRAPHQL_VALIDATION_FAILED');
    assert.ok(ms < 50, `fragment bomb took ${ms.toFixed(1)} ms`);

    // A narrower doubling chain that stays under the depth limit is still stopped by the step budget
    const chain = Array.from({ length: 14 }, (_, i) => `fragment G${i} on Account { ...G${i + 1} ...G${i + 1} }`).join('\n');
    const narrow = raw(`{ accounts { nodes { ...G0 } } }\n${chain}\nfragment G14 on Account { id }`);
    assert.equal(narrow.json.errors[0].message, 'Query is too complex.');
  });

  it('returns a budget or syntax error quickly for every adversarial input (each under 50 ms)', () => {
    const cyclic = '{ accounts { nodes { ...A } } } fragment A on Account { ...B } fragment B on Account { ...A }';
    const selfCycle = '{ accounts { nodes { ...A } } } fragment A on Account { id ...A }';
    const deepChain = `{ accounts { nodes { ...C0 } } }\n${Array.from({ length: 20 }, (_, i) => `fragment C${i} on Account { ...C${i + 1} }`).join('\n')}\nfragment C20 on Account { id }`;
    const cases: Array<[string, string, RegExp]> = [
      ['16 KB of {', '{'.repeat(16_384), /too complex/],
      ['16 KB of "', '"'.repeat(16_384), /Syntax Error|too complex/],
      ['16 KB of #', '#'.repeat(16_384), /Syntax Error/],
      ['16 KB of ...', `{ ${'...'.repeat(5000)} }`, /Syntax Error|too complex/],
      ['over the length cap', `{ accounts {${' '.repeat(16_400)}totalCount } }`, /too complex/],
      ['token flood', `{ ${'a '.repeat(8000)} }`, /too complex/],
      ['long name', `{ ${'a'.repeat(200)} }`, /too complex/],
      ['deep nesting', `${'{ a '.repeat(40)}${'}'.repeat(40)}`, /too complex/],
      ['deep list literal', `{ accounts(first: ${'['.repeat(40)}1${']'.repeat(40)}) { totalCount } }`, /too complex/],
      ['deep type', `query ($a: ${'['.repeat(40)}Int${']'.repeat(40)}) { accounts { totalCount } }`, /too complex/],
      ['too many fragments', `{ accounts { totalCount } }\n${Array.from({ length: 30 }, (_, i) => `fragment X${i} on Account { id }`).join('\n')}`, /too complex/],
      ['cyclic fragments', cyclic, /Cannot spread fragment "A" within itself/],
      ['self cycle', selfCycle, /Cannot spread fragment "A" within itself/],
      ['fragment chain deeper than 16', deepChain, /too complex/],
      ['alias chain', `{ ${Array.from({ length: 13 }, (_, i) => `a${i}: accounts(first: 1) { totalCount }`).join(' ')} }`, /too complex/],
      ['huge alias fan-out', `{ accounts(first: 50) { nodes { ${Array.from({ length: 600 }, (_, i) => `f${i}: id`).join(' ')} } } }`, /too complex/],
      ['introspection fan-out', `{ __schema { ${Array.from({ length: 200 }, (_, i) => `t${i}: types { name kind }`).join(' ')} } }`, /too complex/],
    ];
    for (const [, query] of cases) raw(query); // warm up
    for (const [label, query, pattern] of cases) {
      const { res, ms } = timed(() => query);
      assert.equal(res.payload.status, 400, label);
      assert.match(res.json.errors[0].message, pattern, label);
      assert.ok(ms < 50, `${label} took ${ms.toFixed(1)} ms`);
    }
    assert.equal(GQL_LIMITS.selectionDepth, 16);
  });

  it('never throws on random bytes or mutated queries and always answers well-formed GraphQL', () => {
    const rng = createRng('gql-fuzz');
    const alphabet = '{}()[]:$@!=|&.,#"\\ \n\tabcxyz_019-+eEé\u0000';
    for (let i = 0; i < 3000; i++) {
      let s = '';
      const len = randInt(rng, 0, 120);
      for (let j = 0; j < len; j++) s += alphabet[randInt(rng, 0, alphabet.length - 1)];
      if (!s.trim()) continue;
      assertWellFormed(raw(s), JSON.stringify(s));
    }
    const valid = [
      '{ accounts(first: 3) { nodes { id email role } totalCount pageInfo { hasNextPage endCursor } } }',
      'query Q($n: Int = 2) { a: accounts(first: $n) { ...F } } fragment F on AccountConnection { nodes { id ... on Account { email } } }',
      '{ __schema { types { name fields { name type { kind name ofType { name } } } } } }',
      'mutation { inviteMember(email: "a@b.c") { id } }',
    ];
    for (let i = 0; i < 2000; i++) {
      const src = valid[i % valid.length]!;
      const at = randInt(rng, 0, src.length - 1);
      const op = randInt(rng, 0, 2);
      const ch = alphabet[randInt(rng, 0, alphabet.length - 1)]!;
      const mutated = op === 0 ? src.slice(0, at) + src.slice(at + 1) : op === 1 ? src.slice(0, at) + ch + src.slice(at) : src.slice(0, at) + ch + src.slice(at + 1);
      assertWellFormed(raw(mutated), JSON.stringify(mutated));
      // Same through the JSON envelope with junk variables
      assertWellFormed(q(cfg, mutated, { variables: i % 2 ? { n: 'x', after: {} } : [1, 2], operationName: i % 3 ? undefined : 7 }), 'json envelope');
    }
  });

  it('H1: one response key on two different fields is a validation error, never a merge or a throw', async () => {
    const repros: Array<[string, RegExp]> = [
      ['{ a: __schema { types { name } } a: __type(name:"Query") { fields { name } } }', /^Fields "a" conflict because "__schema" and "__type" are different fields\. Use different aliases on the fields to fetch both if this was intentional\.$/],
      ['{ __schema { x: directives { name } x: types { fields { name } } } }', /^Fields "x" conflict because "directives" and "types" are different fields\./],
      ['{ a: accounts { totalCount } a: __schema { types { name } } }', /^Fields "a" conflict because "accounts" and "__schema" are different fields\./],
      ['{ accounts { n: totalCount n: nodes { id } } }', /^Fields "n" conflict because "totalCount" and "nodes" are different fields\./],
      ['{ ...F a: __typename } fragment F on Query { a: accounts { totalCount } }', /^Fields "a" conflict because "accounts" and "__typename" are different fields\./],
    ];
    for (const [query, expected] of repros) {
      for (const res of [raw(query), q(cfg, query)]) {
        assert.equal(res.payload.status, 400, query);
        assert.match(res.json.errors[0].message, expected);
        assert.equal(res.json.errors[0].extensions.code, 'GRAPHQL_VALIDATION_FAILED');
        assert.equal(res.json.errors[0].locations.length, 1);
        assert.equal(res.json.data, undefined, 'no partially merged data');
      }
    }
    // The same field under one key still merges its selections
    const merged = q(cfg, '{ a: accounts { totalCount } a: accounts { nodes { id } } }');
    assert.equal(merged.payload.status, 200);
    assert.deepEqual(Object.keys(merged.json.data.a), ['totalCount', 'nodes']);

    // Through the engine: an ordinary 400, nothing thrown out of handle()
    const engine = new TarpitEngine(cfg);
    for (const [query] of repros) {
      const result = await engine.handle(
        new Request(new URL(gqlDecoy(cfg).decoy.path, BASE), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query }) }),
        { nowMs: T0, remoteAddress: '198.51.100.77' },
      );
      assert.equal(result.response!.status, 400);
      assert.match(((await result.response!.json()) as Json).errors[0].message, /conflict because/);
    }
  });

  it('H1: an unexpected resolver exception becomes a clean 500 GraphQL error body, never a rethrow', () => {
    const names = (q(cfg, '{ __type(name: "Mutation") { fields { name } } }').json.data.__type.fields as Array<{ name: string }>).map((f) => f.name);
    const stub = mock.method(Date.prototype, 'toISOString', () => {
      throw new TypeError('simulated resolver bug');
    });
    const statuses: number[] = [];
    try {
      for (const name of names) {
        const res = q(cfg, `mutation { ${name} { id } }`);
        statuses.push(res.payload.status);
        if (res.payload.status !== 500) continue;
        assert.deepEqual(res.json, { errors: [{ message: 'Internal server error', extensions: { code: 'INTERNAL_SERVER_ERROR' } }] });
        assert.match(res.payload.contentType, /^application\/json/);
        assert.equal(res.payload.body.includes('simulated'), false, 'the exception text is never served');
        assert.deepEqual(res.payload.emittedCanaries, []);
        assert.equal(res.payload.agentAction, 'graphql_mutation');
      }
    } finally {
      stub.mock.restore();
    }
    assert.ok(statuses.includes(500), `no minting mutation reached the stubbed call: ${statuses.join(',')}`);
  });

  it('applies no regular expression to query text (static check of both modules)', () => {
    for (const file of ['src/core/graphql-parser.ts', 'src/core/graphql-resolver.ts']) {
      const src = fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
      const code = src
        .split('\n')
        .filter((line) => !line.trim().startsWith('//') && !line.trim().startsWith('*') && !line.trim().startsWith('/*'))
        .join('\n');
      assert.equal(/\.(?:test|exec|match|matchAll|search)\(/.test(code), false, `${file} uses a regex method`);
      assert.equal(/\.(?:replace|replaceAll|split)\(\s*\//.test(code), false, `${file} uses a regex literal`);
      assert.equal(/new RegExp|RegExp\(/.test(code), false, `${file} builds a RegExp`);
      assert.equal(/[=(,:]\s*\/(?![/*])[^/\n]+\/[dgimsuy]*\s*[.;,)]/.test(code), false, `${file} contains a regex literal`);
    }
  });
});
