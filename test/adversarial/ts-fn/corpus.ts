/**
 * Shared harness for the TS-FN adversarial corpus (TS-FN-001, TS-FN-002).
 *
 * Every case ships
 *   cases/NN-slug/fixture.sql   -- the schema SQL a tenant would run (human-readable docs)
 *   cases/NN-slug/snapshot.json -- the CatalogSnapshot the catalog capture would derive from it,
 *                                  validated against catalogSnapshotSchema in corpus.test.ts
 *   cases/NN-slug/meta.json     -- kind, expected findings, and (for evasions) the gap record
 *
 * The scanner is driven through the unit-level entry point runStaticRules(snapshot, config),
 * the same approach as test/adversarial/ts-ft. Only the snapshot matters to the rules; the
 * fixture SQL documents the SQL shapes the snapshot models (grants, proconfig, prosdef),
 * mirroring packages/catalog/src/index.ts FUNCTIONS_QUERY (lines 300-326): executeRoles can
 * only contain 'anon', 'authenticated' or 'public'; 'public' is emitted only when PUBLIC also
 * holds an explicit EXECUTE acl on the function plus USAGE on the function schema; anon and
 * authenticated require effective schema USAGE plus function EXECUTE; functions in schemas
 * outside the capture list are invisible (n.nspname = ANY($1)).
 */
import { readFileSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';

export const CASES_DIR = join(import.meta.dirname, 'cases');
export const FAMILY = 'ts-fn';
export const RULE_IDS = ['TS-FN-001', 'TS-FN-002'] as const;

export type FnFinding = { ruleId: string; function: string };

export type CaseGap = {
  class: string;
  /** Root cause pinned to file:line in the rule (or catalog capture) source. */
  rootCause: string;
  currentBehavior: string;
  desiredBehavior: string;
};

export type CaseMeta = {
  family: 'ts-fn';
  id: string;
  kind: 'control' | 'evasion' | 'precision';
  /** Rule ids this family must consider for the case (documentation). */
  rules: string[];
  description: string;
  files: { schema: string; snapshot: string; config: string };
  /** Exact multiset of TS-FN-* findings the CURRENT rule pack must produce for this case. */
  assert: { findings: FnFinding[] };
  /** Set when the case documents a gap: what the rule pack SHOULD produce once fixed. */
  want: { findings: FnFinding[] } | null;
  gap: CaseGap | null;
};

export function sortFindings(findings: FnFinding[]): FnFinding[] {
  return [...findings].sort(
    (a, b) => a.ruleId.localeCompare(b.ruleId) || a.function.localeCompare(b.function),
  );
}

export async function loadCaseDirs(): Promise<string[]> {
  const entries = await readdir(CASES_DIR, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isDirectory() && /^\d\d-/.test(entry.name))
    .map((entry) => entry.name)
    .sort();
}

export function loadCaseMeta(slug: string): CaseMeta {
  const meta = JSON.parse(readFileSync(join(CASES_DIR, slug, 'meta.json'), 'utf8')) as CaseMeta;
  const familySeen: string = meta.family;
  const familyExpected: string = FAMILY;
  if (meta.family !== FAMILY) {
    throw new Error(`${slug}/meta.json family is ${familySeen}, expected ${familyExpected}`);
  }
  return meta;
}

export function readFixtureSql(slug: string): string {
  return readFileSync(join(CASES_DIR, slug, 'fixture.sql'), 'utf8');
}

export type FixtureFunctionPin = {
  /** Schema from the (possibly qualified) CREATE FUNCTION name; null when unqualified. */
  schema: string | null;
  name: string;
  /** search_path elements exactly as spelled in the fixture, or null when the function pins nothing. */
  searchPath: string[] | null;
};

/**
 * Parses `CREATE FUNCTION ... SET search_path = <value>` pins out of a fixture so the
 * drift guard can compare them against the snapshot's proconfig capture.
 */
export function parseFixtureSearchPaths(sql: string): FixtureFunctionPin[] {
  const pins: FixtureFunctionPin[] = [];
  const head = /CREATE\s+FUNCTION\s+(?:(?:"[^"]+"|[\w$]+)\s*\.\s*)?(?:"[^"]+"|[\w$]+)/gi;
  let match: RegExpExecArray | null;
  while ((match = head.exec(sql)) !== null) {
    const qualified = match[0].replace(/^CREATE\s+FUNCTION\s+/i, '').trim();
    const parts = qualified.split('.');
    const name = (parts[parts.length - 1] ?? '').trim();
    const schema = parts.length > 1 ? parts.slice(0, -1).join('.').trim() : null;
    const rest = sql.slice(match.index + match[0].length);
    const bodyStart = rest.search(/\bAS\s+\$/i);
    const header = bodyStart === -1 ? rest : rest.slice(0, bodyStart);
    const pin = header.match(/SET\s+search_path\s*=\s*([^\n;]+)/i);
    pins.push({
      schema,
      name,
      searchPath: pin?.[1]
        ? pin[1]
            .split(',')
            .map((element) => element.trim())
            .filter(Boolean)
        : null,
    });
  }
  return pins;
}

/** The search_path elements a snapshot function's proconfig declares, or null when unpinned. */
export function snapshotSearchPath(proconfig: string[] | undefined): string[] | null {
  const entry = proconfig?.find((candidate) => /^search_path\s*=/i.test(candidate));
  if (!entry) return null;
  return entry
    .slice(entry.indexOf('=') + 1)
    .split(',')
    .map((element) => element.trim())
    .filter(Boolean);
}
