import type {
  CatalogFunction,
  CatalogSnapshot,
  CatalogTable,
  CatalogView,
} from '@tenantshield/catalog';
import type { TenantShieldConfig } from '@tenantshield/config';
import { createFindingFingerprint, type Finding } from '@tenantshield/findings';

type FindingWithoutFingerprint = Omit<Finding, 'fingerprint'>;

const DOCS_BASE = 'https://github.com/tensorjetai/tenantshield#';

function finding(input: FindingWithoutFingerprint): Finding {
  return { ...input, fingerprint: createFindingFingerprint(input) };
}

function reproduction(table: CatalogTable, details: string): Finding['reproduction'] {
  return { command: 'tenantshield scan', details: `${table.schema}.${table.name}: ${details}` };
}

function configuredResource(
  config: TenantShieldConfig,
  resourceObject: { schema: string; name: string },
) {
  return Object.entries(config.resources).find(([name, resource]) => {
    return name === resourceObject.name && (resource.schema ?? 'public') === resourceObject.schema;
  })?.[1];
}

function hasDataApiTableAccess(table: CatalogTable): boolean {
  return table.grants.some(
    (grant) =>
      ['public', 'anon', 'authenticated'].includes(grant.role) &&
      grant.privileges.some((privilege) =>
        ['select', 'insert', 'update', 'delete'].includes(privilege),
      ),
  );
}

type TopLevelOccurrence = { index: number; text: string };

const REQUEST_IDENTITY_PATTERN =
  /auth\s*\.\s*(?:uid|jwt)\s*\(|current_setting\s*\(\s*['"]request\.jwt\./i;

const BOOLEAN_CONNECTIVE_PATTERN = /\b(?:and|or|not)\b/;

/** wave-2b P3 rls G1: current_setting GUCs outside request.jwt.* are session-spoofable
 *  (any SQL in the session can set_config), so a boundary sourced from them is unverified. */
const GUC_OUTSIDE_REQUEST = /current_setting\s*\(\s*['"](?!request\.jwt\.)/i;

function topLevelOccurrences(expression: string, pattern: RegExp): TopLevelOccurrence[] {
  const occurrences: TopLevelOccurrence[] = [];
  const matcher = new RegExp(
    pattern.source,
    pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`,
  );
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < expression.length; i += 1) {
    const char = expression[i]!;
    if (quote) {
      if (char === quote) {
        if (expression[i + 1] === quote) i += 1;
        else quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '(') {
      depth += 1;
      continue;
    }
    if (char === ')') {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    matcher.lastIndex = i;
    const match = matcher.exec(expression);
    if (!match || match.index !== i) continue;
    occurrences.push({ index: i, text: match[0] });
    for (const matched of match[0]) {
      if (matched === '(') depth += 1;
      if (matched === ')') depth -= 1;
    }
    i += match[0].length - 1;
  }
  return occurrences;
}

function splitTopLevel(expression: string, pattern: RegExp): string[] {
  const parts: string[] = [];
  let cursor = 0;
  for (const { index, text } of topLevelOccurrences(expression, pattern)) {
    parts.push(expression.slice(cursor, index));
    cursor = index + text.length;
  }
  parts.push(expression.slice(cursor));
  return parts;
}

function balancedGroupEnd(expression: string, openIndex: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIndex; i < expression.length; i += 1) {
    const char = expression[i]!;
    if (quote) {
      if (char === quote) {
        if (expression[i + 1] === quote) i += 1;
        else quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '(') depth += 1;
    if (char === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function stripOuterParens(expression: string): string {
  let current = expression.trim();
  while (current.startsWith('(') && balancedGroupEnd(current, 0) === current.length - 1) {
    current = current.slice(1, -1).trim();
  }
  return current;
}

function stripTrailingCasts(operand: string): string {
  let current = operand.trim();
  for (;;) {
    const match = current.match(
      /::\s*(?:"(?:[^"]|"")+"|[a-z_][\w$]*)(?:\s*\(\s*[^\s()]+\s*\))?(?:\s*\[\s*\])*$/i,
    );
    if (!match || match.index === undefined || match.index === 0) break;
    current = current.slice(0, match.index).trim();
  }
  return current;
}

function stripOperandWrappers(operand: string): string {
  let current = operand.trim();
  for (;;) {
    const stripped = stripOuterParens(stripTrailingCasts(current));
    if (stripped === current) return stripped;
    current = stripped;
  }
}

function hasTopLevelWord(expression: string, word: RegExp): boolean {
  return topLevelOccurrences(expression, word).length > 0;
}

function isTenantOperand(operand: string, tenantColumn: string): boolean {
  const stripped = stripOperandWrappers(operand);
  if (!stripped || hasTopLevelWord(stripped, BOOLEAN_CONNECTIVE_PATTERN)) return false;
  if (
    !/^(?:"(?:[^"]|"")+"|[a-z_][\w$]*)(?:\s*\.\s*(?:"(?:[^"]|"")+"|[a-z_][\w$]*))*$/i.test(stripped)
  ) {
    return false;
  }
  const segments = stripped.split('.').map((segment) => segment.trim().replaceAll('"', ''));
  const column = segments[segments.length - 1]!.toLowerCase();
  return column === tenantColumn.toLowerCase();
}

function isRequestIdentityOperand(
  operand: string,
  options: { allowSubqueryConnectives?: boolean } = {},
): boolean {
  const stripped = stripOperandWrappers(operand);
  if (!stripped) return false;
  const isSelectSubquery = /^select\b/i.test(stripped);
  if (
    !(options.allowSubqueryConnectives && isSelectSubquery) &&
    hasTopLevelWord(stripped, BOOLEAN_CONNECTIVE_PATTERN)
  ) {
    return false;
  }
  return REQUEST_IDENTITY_PATTERN.test(stripped);
}

function isNumericLiteral(operand: string): boolean {
  return /^\d+(?:\.\d+)?$/.test(operand);
}

function isAuthPresenceCheck(term: string): boolean {
  const unwrapped = stripOuterParens(term);
  if (
    /^(?:\(\s*select\s+(?:\(\s*)*)?(?:auth\s*\.\s*(?:uid|jwt|role|email)\s*\(\s*\)|current_setting\s*\(\s*['"]request\.jwt\.(?:claims|claim\.sub)['"][^)]*\))(?:\s*\))*\s+is\s+not\s+null$/i.test(
      unwrapped,
    )
  ) {
    return true;
  }
  const roleExpr =
    /^(?:auth\s*\.\s*role\s*\(\s*\)|(?:\(\s*select\s+(?:\(\s*)*)?auth\s*\.\s*jwt\s*\(\s*\)(?:\s*\))*\s*->>?\s*'role'|current_setting\s*\(\s*['"]request\.jwt\.claim\.role['"][^)]*\))$/i;
  const roleLiteral = /^'(?:authenticated|anon)'$/i;
  for (const { index } of topLevelOccurrences(unwrapped, /=/)) {
    if (/[<>!]$/.test(unwrapped.slice(0, index).trimEnd())) continue;
    const left = stripOperandWrappers(unwrapped.slice(0, index));
    const right = stripOperandWrappers(unwrapped.slice(index + 1));
    if (
      (roleExpr.test(left) && roleLiteral.test(right)) ||
      (roleExpr.test(right) && roleLiteral.test(left))
    ) {
      return true;
    }
  }
  return false;
}

function isUnconditionalConjunction(expression: string): boolean {
  const terms = splitTopLevel(stripOuterParens(expression), /\band\b/);
  return (
    terms.length > 0 &&
    terms.every((term) => {
      const unwrapped = stripOuterParens(term);
      if (!unwrapped) return false;
      if (unwrapped === 'true') return true;
      if (isAuthPresenceCheck(unwrapped)) return true;
      // A bare `col IS [NOT] NULL` term never binds a row to the caller (wave-2b P3:
      // ts-rls G3/G4 — null-check-only boundaries passed as tenant scoping). Conjunctions
      // with a real tenant comparison still gate correctly: every() demands ALL terms be
      // unconditional, so `tenant_id = auth.uid() AND deleted_at IS NULL` stays conditional.
      if (/\bis\s+(?:not\s+)?null\b/i.test(unwrapped)) return true;
      const comparisonPatterns = [/\bis\s+not\s+distinct\s+from\b/, /=/];
      for (const pattern of comparisonPatterns) {
        for (const { index, text } of topLevelOccurrences(unwrapped, pattern)) {
          const leftText = unwrapped.slice(0, index).trim();
          if (pattern.source === '=' && /[<>!]$/.test(leftText)) continue;
          const left = stripOperandWrappers(leftText);
          const right = stripOperandWrappers(unwrapped.slice(index + text.length));
          if (left && left === right) return true;
          if (isNumericLiteral(left) && isNumericLiteral(right) && Number(left) === Number(right)) {
            return true;
          }
        }
      }
      if (/\bor\b/.test(unwrapped) && splitTopLevel(unwrapped, /\bor\b/).length > 1) {
        return isExplicitlyUnconditional(unwrapped);
      }
      return false;
    })
  );
}

function isExplicitlyUnconditional(expression: string | null): boolean {
  if (expression === null) return false;
  const normalized = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  const unwrapped = stripOuterParens(normalized);
  if (!unwrapped) return false;
  return splitTopLevel(unwrapped, /\bor\b/).some((branch) => isUnconditionalConjunction(branch));
}

function effectivePolicyRoles(policy: CatalogTable['policies'][number]): readonly string[] {
  return policy.effectiveRoles ?? policy.roles;
}

type CrudOperation = 'select' | 'insert' | 'update' | 'delete';

function policyAppliesToRole(policy: CatalogTable['policies'][number], role: string): boolean {
  const roles = effectivePolicyRoles(policy);
  return roles.includes('public') || roles.includes(role);
}

function policyAppliesToOperation(
  policy: CatalogTable['policies'][number],
  operation: CrudOperation,
): boolean {
  return policy.command === 'all' || policy.command === operation;
}

function activePolicyPairs(
  table: CatalogTable,
  policy: CatalogTable['policies'][number],
): { role: string; operation: CrudOperation }[] {
  const pairs: { role: string; operation: CrudOperation }[] = [];
  for (const grant of table.grants) {
    if (!['anon', 'authenticated'].includes(grant.role)) continue;
    for (const operation of grant.privileges) {
      if (!['select', 'insert', 'update', 'delete'].includes(operation)) continue;
      const crudOperation = operation as CrudOperation;
      if (
        policyAppliesToRole(policy, grant.role) &&
        policyAppliesToOperation(policy, crudOperation)
      ) {
        pairs.push({ role: grant.role, operation: crudOperation });
      }
    }
  }
  return pairs;
}

function fullyGuardedByRestrictivePolicies(
  table: CatalogTable,
  policy: CatalogTable['policies'][number],
  tenantColumn: string | undefined,
): boolean {
  if (!tenantColumn) return false;
  const pairs = activePolicyPairs(table, policy);
  return (
    pairs.length > 0 &&
    pairs.every(({ role, operation }) =>
      table.policies.some(
        (candidate) =>
          !candidate.permissive &&
          policyAppliesToRole(candidate, role) &&
          policyAppliesToOperation(candidate, operation) &&
          restrictivePolicyGuardsTenant(candidate, operation, tenantColumn),
      ),
    )
  );
}

function termBindsTenantToRequest(term: string, tenantColumn: string): boolean {
  const expression = stripOuterParens(term);
  if (!expression || /^not\b/.test(expression)) return false;

  for (const { index, text } of topLevelOccurrences(expression, /\bexists\s*\(/i)) {
    const openIndex = index + text.lastIndexOf('(');
    const closeIndex = balancedGroupEnd(expression, openIndex);
    if (closeIndex < 0) return false;
    const subquery = expression.slice(openIndex + 1, closeIndex);
    const escapedTenantColumn = tenantColumn.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const innerAliases = new Set<string>();
    const relationPattern =
      /\b(?:from|join)\s+(?:"([^"]+)"|([a-z_][\w$]*))(?:\s*\.\s*(?:"([^"]+)"|([a-z_][\w$]*)))?(?:\s+(?:as\s+)?(?:"([^"]+)"|([a-z_][\w$]*)))?/gi;
    const reservedAliases = new Set([
      'where',
      'join',
      'left',
      'right',
      'full',
      'inner',
      'cross',
      'on',
      'group',
      'order',
      'limit',
    ]);
    for (const relation of subquery.matchAll(relationPattern)) {
      const relationName = (
        relation[3] ??
        relation[4] ??
        relation[1] ??
        relation[2] ??
        ''
      ).toLowerCase();
      const alias = (relation[5] ?? relation[6] ?? '').toLowerCase();
      if (relationName) innerAliases.add(relationName);
      if (alias && !reservedAliases.has(alias)) innerAliases.add(alias);
    }
    const correlatedTenant = new RegExp(
      `(?:"([^"]+)"|([a-z_][\\w$]*))\\s*\\.\\s*(?:"${escapedTenantColumn}"|${escapedTenantColumn})\\b`,
      'i',
    );
    const tenantReference = subquery.match(correlatedTenant);
    const qualifier = (tenantReference?.[1] ?? tenantReference?.[2] ?? '').toLowerCase();
    if (qualifier && !innerAliases.has(qualifier) && REQUEST_IDENTITY_PATTERN.test(subquery))
      return true;
  }

  for (const { index, text } of topLevelOccurrences(expression, /\bis\s+not\s+distinct\s+from\b/)) {
    if (
      (isTenantOperand(expression.slice(0, index), tenantColumn) &&
        isRequestIdentityOperand(expression.slice(index + text.length))) ||
      (isRequestIdentityOperand(expression.slice(0, index)) &&
        isTenantOperand(expression.slice(index + text.length), tenantColumn))
    ) {
      return true;
    }
  }

  for (const { index, text } of topLevelOccurrences(expression, /\bin\s*\(/)) {
    if (/\bnot\s*$/.test(expression.slice(0, index))) continue;
    const openIndex = index + text.length - 1;
    const closeIndex = balancedGroupEnd(expression, openIndex);
    if (closeIndex === -1) return false;
    if (expression.slice(closeIndex + 1).trim()) return false;
    return (
      isTenantOperand(expression.slice(0, index), tenantColumn) &&
      isRequestIdentityOperand(expression.slice(openIndex + 1, closeIndex), {
        allowSubqueryConnectives: true,
      })
    );
  }

  for (const { index } of topLevelOccurrences(expression, /=/)) {
    if (/[<>!]$/.test(expression.slice(0, index).trimEnd())) continue;
    if (
      (isTenantOperand(expression.slice(0, index), tenantColumn) &&
        isRequestIdentityOperand(expression.slice(index + 1))) ||
      (isRequestIdentityOperand(expression.slice(0, index)) &&
        isTenantOperand(expression.slice(index + 1), tenantColumn))
    ) {
      return true;
    }
  }
  return false;
}

function expressionBindsTenantToRequest(expression: string | null, tenantColumn: string): boolean {
  if (!expression) return false;
  const normalized = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  const unwrapped = stripOuterParens(normalized);
  if (!unwrapped || splitTopLevel(unwrapped, /\bor\b/).length > 1) return false;
  return splitTopLevel(unwrapped, /\band\b/).some((term) =>
    termBindsTenantToRequest(term, tenantColumn),
  );
}

function restrictivePolicyGuardsTenant(
  policy: CatalogTable['policies'][number],
  operation: CrudOperation,
  tenantColumn: string,
): boolean {
  if (operation === 'insert') {
    return expressionBindsTenantToRequest(
      policy.checkExpression ?? policy.usingExpression,
      tenantColumn,
    );
  }
  if (operation === 'select' || operation === 'delete') {
    return expressionBindsTenantToRequest(policy.usingExpression, tenantColumn);
  }
  return (
    expressionBindsTenantToRequest(policy.usingExpression, tenantColumn) &&
    expressionBindsTenantToRequest(policy.checkExpression ?? policy.usingExpression, tenantColumn)
  );
}

function hasUnconditionalPolicyBoundary(policy: CatalogTable['policies'][number]): boolean {
  if (policy.command === 'insert') {
    return policy.checkExpression === null || isExplicitlyUnconditional(policy.checkExpression);
  }

  const usingIsUnconditional =
    policy.usingExpression === null || isExplicitlyUnconditional(policy.usingExpression);
  if (policy.command === 'select' || policy.command === 'delete') return usingIsUnconditional;

  const effectiveCheck = policy.checkExpression ?? policy.usingExpression;
  return (
    usingIsUnconditional || effectiveCheck === null || isExplicitlyUnconditional(effectiveCheck)
  );
}

function lacksEffectiveWriteCheck(policy: CatalogTable['policies'][number]): boolean {
  if (!policy.permissive) return false;
  // wave-2b P3/G3: a WITH CHECK that is unconditional-without-tenant-binding (bare
  // null-checks, true, auth-presence only) does not stop writes into any tenant.
  if (policy.command === 'insert')
    return policy.checkExpression === null || isUnconditionalConjunction(policy.checkExpression);
  if (policy.command !== 'update' && policy.command !== 'all') return false;
  const effectiveCheck = policy.checkExpression ?? policy.usingExpression;
  return effectiveCheck === null || isUnconditionalConjunction(effectiveCheck);
}

function usesUserEditableMetadata(policy: CatalogTable['policies'][number]): boolean {
  return [policy.usingExpression, policy.checkExpression].some((expression) => {
    if (!expression) return false;
    const readsRequestClaims =
      /\bauth\s*\.\s*jwt\s*\(/i.test(expression) ||
      /\bcurrent_setting\s*\(\s*['"]request\.jwt\.claims\b/i.test(expression);
    return (
      /\braw_user_meta_data\b/i.test(expression) ||
      (/\buser_metadata\b/i.test(expression) && readsRequestClaims)
    );
  });
}

function usesDeprecatedAuthHelper(policy: CatalogTable['policies'][number]): boolean {
  return [policy.usingExpression, policy.checkExpression].some(
    (expression) => expression !== null && /\bauth\s*\.\s*(?:role|email)\s*\(/i.test(expression),
  );
}

function rlsDisabledFinding(table: CatalogTable): Finding {
  return finding({
    ruleId: 'TS-RLS-001',
    title: 'Exposed table without RLS',
    severity: 'critical',
    confidence: 'high',
    source: 'static',
    schema: table.schema,
    table: table.name,
    expected: 'RLS enabled on exposed table',
    observed: 'RLS is disabled',
    reproduction: reproduction(table, 'inspect relrowsecurity'),
    remediation: 'Enable RLS and add tenant-scoped policies before granting Data API roles.',
    documentationUrl: `${DOCS_BASE}ts-rls-001`,
  });
}

function exposedForeignTableFinding(table: CatalogTable): Finding {
  const roles = table.grants
    .filter((grant) => ['anon', 'authenticated'].includes(grant.role))
    .map((grant) => grant.role)
    .sort();
  return finding({
    ruleId: 'TS-FT-001',
    title: 'Foreign table is exposed through the Data API',
    severity: 'critical',
    confidence: 'high',
    source: 'static',
    schema: table.schema,
    table: table.name,
    role: roles.join(', '),
    expected: 'Foreign table kept in a private, unexposed schema',
    observed: 'Data API role has access, but foreign tables do not provide RLS',
    reproduction: reproduction(table, 'inspect foreign-table grants and exposed schemas'),
    remediation:
      'Move the foreign table to a private schema and revoke Data API access; expose only filtered data through a secured function when required.',
    documentationUrl: `${DOCS_BASE}ts-ft-001`,
  });
}

function ownerBypassFinding(table: CatalogTable, roles: readonly string[]): Finding {
  return finding({
    ruleId: 'TS-RLS-007',
    title: 'Data API role inherits table ownership and bypasses RLS',
    severity: 'critical',
    confidence: 'high',
    source: 'static',
    schema: table.schema,
    table: table.name,
    role: roles.join(', '),
    expected: 'Forced RLS or no effective Data API ownership',
    observed: 'Table ownership bypasses unforced row-level security',
    reproduction: reproduction(table, 'inspect relowner and relforcerowsecurity'),
    remediation:
      'Transfer table ownership to a non-API migration role or enable FORCE ROW LEVEL SECURITY.',
    documentationUrl: `${DOCS_BASE}ts-rls-007`,
  });
}

function policyCoversOperationForRole(
  policy: CatalogTable['policies'][number],
  operation: CrudOperation,
  role: string,
): boolean {
  if (!policy.permissive) return false;
  if (policy.command !== 'all' && policy.command !== operation) return false;
  const effective = effectivePolicyRoles(policy);
  return (
    policy.roles.includes('public') || effective.includes('public') || effective.includes(role)
  );
}

function missingPolicyFindings(table: CatalogTable): Finding[] {
  const findings: Finding[] = [];
  for (const grant of table.grants) {
    if (!['public', 'anon', 'authenticated'].includes(grant.role)) continue;
    for (const operation of grant.privileges) {
      if (
        operation !== 'select' &&
        operation !== 'insert' &&
        operation !== 'update' &&
        operation !== 'delete'
      )
        continue;
      const covered =
        grant.role === 'public'
          ? (['anon', 'authenticated'] as const).every((role) =>
              table.policies.some((policy) =>
                policyCoversOperationForRole(policy, operation, role),
              ),
            )
          : table.policies.some((policy) =>
              policyCoversOperationForRole(policy, operation, grant.role),
            );
      if (covered) continue;
      findings.push(
        finding({
          ruleId: 'TS-RLS-002',
          title: 'Granted operation has no applicable RLS policy',
          severity: 'high',
          confidence: 'high',
          source: 'static',
          schema: table.schema,
          table: table.name,
          role: grant.role,
          operation,
          expected: `Applicable ${operation.toUpperCase()} policy for ${grant.role}`,
          observed: 'No matching policy',
          reproduction: reproduction(table, `${grant.role} has ${operation.toUpperCase()} grant`),
          remediation: `Add a tenant-scoped ${operation.toUpperCase()} policy or revoke the ${operation.toUpperCase()} grant.`,
          documentationUrl: `${DOCS_BASE}ts-rls-002`,
        }),
      );
    }
  }
  return findings;
}

/**
 * wave-2b P3 rls G1/G2: an unverified boundary is one whose identity source is a plain
 * app GUC (spoofable via set_config), or one that binds the caller to a column other than
 * the configured tenant column while never binding that column. Both leave tenant rows
 * reachable despite looking conditional, so TS-RLS-003 must not stay silent on them.
 */
function scanTenantBindings(
  expression: string,
  tenantColumn: string,
): { bindsTenant: boolean; bindsOther: boolean } {
  const normalized = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  const terms = splitTopLevel(stripOuterParens(normalized), /\band\b/);
  let bindsTenant = false;
  let bindsOther = false;
  for (const term of terms) {
    const t = stripOuterParens(term);
    if (!REQUEST_IDENTITY_PATTERN.test(t)) continue;
    if (isAuthPresenceCheck(t)) continue;
    for (const { index } of topLevelOccurrences(t, /=/)) {
      const left = stripOperandWrappers(t.slice(0, index));
      const right = stripOperandWrappers(t.slice(index + 1));
      const leftId = REQUEST_IDENTITY_PATTERN.test(left);
      const rightId = REQUEST_IDENTITY_PATTERN.test(right);
      if (leftId === rightId) continue;
      const column = leftId ? right : left;
      if (!/^[a-z_][\w$]*(\.[a-z_][\w$]*)*$/.test(column)) continue;
      const bare = column.split('.').pop()!;
      if (bare === tenantColumn.toLowerCase()) bindsTenant = true;
      else bindsOther = true;
    }
  }
  return { bindsTenant, bindsOther };
}

function hasUnverifiedBoundary(
  policy: CatalogTable['policies'][number],
  tenantColumn?: string,
): boolean {
  const expressions = [policy.usingExpression, policy.checkExpression].filter(
    (value): value is string => Boolean(value),
  );
  // wave-2d strict-review R1: binding state is PER POLICY, not per expression — a USING
  // that binds the tenant column plus a CHECK that binds another column is not "wrong
  // column" (the tenant binding protects reads), and an app GUC next to a real tenant
  // binding is a feature flag, not the boundary itself.
  let bindsTenant = false;
  let bindsOther = false;
  if (tenantColumn) {
    for (const expression of expressions) {
      const scanned = scanTenantBindings(expression, tenantColumn);
      bindsTenant = bindsTenant || scanned.bindsTenant;
      bindsOther = bindsOther || scanned.bindsOther;
    }
  }
  if (!bindsTenant) {
    for (const expression of expressions) {
      if (GUC_OUTSIDE_REQUEST.test(expression)) return true;
    }
  }
  return bindsOther && !bindsTenant;
}

function unconditionalPolicyFindings(table: CatalogTable, tenantColumn?: string): Finding[] {
  const findings: Finding[] = [];
  for (const policy of table.policies) {
    if (effectivePolicyRoles(policy).length === 0) continue;
    if (
      !policy.permissive ||
      activePolicyPairs(table, policy).length === 0 ||
      (!hasUnconditionalPolicyBoundary(policy) && !hasUnverifiedBoundary(policy, tenantColumn)) ||
      fullyGuardedByRestrictivePolicies(table, policy, tenantColumn)
    ) {
      continue;
    }
    findings.push(
      finding({
        ruleId: 'TS-RLS-003',
        title: 'Unconditional effective RLS policy expression',
        severity: 'high',
        confidence: 'high',
        source: 'static',
        schema: table.schema,
        table: table.name,
        policy: policy.name,
        expected: 'Tenant-scoped policy expression',
        observed:
          'An effective USING or WITH CHECK boundary is omitted, unconditional, or auth-only without tenant scoping',
        reproduction: reproduction(table, `policy ${policy.name}`),
        remediation:
          'Replace the unconditional expression with an explicit ownership or tenant predicate.',
        documentationUrl: `${DOCS_BASE}ts-rls-003`,
      }),
    );
  }
  return findings;
}

function unintendedRoleFindings(
  table: CatalogTable,
  expectedRoles: ReadonlySet<string>,
): Finding[] {
  const findings: Finding[] = [];
  for (const policy of table.policies) {
    if (!policy.permissive || effectivePolicyRoles(policy).length === 0) continue;
    for (const role of new Set(activePolicyPairs(table, policy).map((pair) => pair.role))) {
      if (expectedRoles.has(role)) continue;
      findings.push(
        finding({
          ruleId: 'TS-RLS-004',
          title: 'Policy grants access to an unintended role',
          severity: 'high',
          confidence: 'medium',
          source: 'static',
          schema: table.schema,
          table: table.name,
          policy: policy.name,
          role,
          expected: `Permissive policy roles limited to ${[...expectedRoles].join(', ')}`,
          observed: `Permissive policy grants access to ${role}`,
          reproduction: reproduction(table, `policy ${policy.name} role ${role}`),
          remediation: 'Restrict the permissive policy TO clause to intended Data API roles.',
          documentationUrl: `${DOCS_BASE}ts-rls-004`,
        }),
      );
    }
  }
  return findings;
}

function userEditableMetadataFindings(table: CatalogTable): Finding[] {
  const findings: Finding[] = [];
  for (const policy of table.policies) {
    if (
      effectivePolicyRoles(policy).length === 0 ||
      activePolicyPairs(table, policy).length === 0 ||
      !usesUserEditableMetadata(policy)
    ) {
      continue;
    }
    findings.push(
      finding({
        ruleId: 'TS-RLS-008',
        title: 'RLS policy trusts user-editable authorization metadata',
        severity: 'high',
        confidence: 'high',
        source: 'static',
        schema: table.schema,
        table: table.name,
        policy: policy.name,
        expected: 'Authorization data sourced from trusted app_metadata or database state',
        observed: 'Policy expression references user-editable user_metadata',
        reproduction: reproduction(table, `policy ${policy.name}`),
        remediation:
          'Move authorization data to app_metadata or trusted database tables and update the policy predicate.',
        documentationUrl: `${DOCS_BASE}ts-rls-008`,
      }),
    );
  }
  return findings;
}

function deprecatedAuthHelperFindings(table: CatalogTable): Finding[] {
  const findings: Finding[] = [];
  for (const policy of table.policies) {
    if (
      effectivePolicyRoles(policy).length === 0 ||
      activePolicyPairs(table, policy).length === 0 ||
      !usesDeprecatedAuthHelper(policy)
    ) {
      continue;
    }
    findings.push(
      finding({
        ruleId: 'TS-RLS-009',
        title: 'RLS policy uses a deprecated Supabase auth helper',
        severity: 'low',
        confidence: 'high',
        source: 'static',
        schema: table.schema,
        table: table.name,
        policy: policy.name,
        expected: 'Native policy TO roles and supported auth.jwt() claims',
        observed: 'Policy expression calls deprecated auth.role() or auth.email()',
        reproduction: reproduction(table, `policy ${policy.name}`),
        remediation:
          'Replace auth.role() with a policy TO clause and auth.email() with the email claim from auth.jwt().',
        documentationUrl: `${DOCS_BASE}ts-rls-009`,
      }),
    );
  }
  return findings;
}

function missingWriteCheckFindings(table: CatalogTable): Finding[] {
  const findings: Finding[] = [];
  for (const policy of table.policies) {
    if (effectivePolicyRoles(policy).length === 0) continue;
    if (
      !lacksEffectiveWriteCheck(policy) ||
      !activePolicyPairs(table, policy).some(
        ({ operation }) => operation === 'insert' || operation === 'update',
      )
    ) {
      continue;
    }
    findings.push(
      finding({
        ruleId: 'TS-RLS-005',
        title: 'Write policy lacks an effective WITH CHECK boundary',
        severity: 'medium',
        confidence: 'high',
        source: 'static',
        schema: table.schema,
        table: table.name,
        policy: policy.name,
        operation: policy.command === 'insert' ? 'insert' : 'update',
        expected: 'Tenant-scoped effective WITH CHECK expression',
        observed: 'No WITH CHECK or inheritable USING expression is defined',
        reproduction: reproduction(table, `policy ${policy.name}`),
        remediation: 'Add a tenant-scoped WITH CHECK expression for inserted or updated rows.',
        documentationUrl: `${DOCS_BASE}ts-rls-005`,
      }),
    );
  }
  return findings;
}

function bypassFinding(snapshot: CatalogSnapshot): Finding | null {
  if (!snapshot.database.isSuperuser && !snapshot.database.canBypassRls) return null;
  return finding({
    ruleId: 'TS-RLS-006',
    title: 'Privileged database connection requires verified role switching',
    severity: 'medium',
    confidence: 'medium',
    source: 'static',
    role: snapshot.database.currentRole,
    expected: 'Verified non-superuser effective role for each dynamic case',
    observed: snapshot.database.isSuperuser
      ? 'Current role is superuser'
      : 'Current role has BYPASSRLS',
    reproduction: {
      command: 'tenantshield doctor',
      details: 'inspect current database role attributes',
    },
    remediation:
      'Use only a disposable local database. Dynamic cases verify the effective role after SET LOCAL ROLE and fail closed.',
    documentationUrl: `${DOCS_BASE}ts-rls-006`,
  });
}

function securityDefinerFinding(fn: CatalogFunction): Finding {
  const signature = `${fn.name}(${fn.identityArguments})`;
  return finding({
    ruleId: 'TS-FN-001',
    title: 'Exposed SECURITY DEFINER function',
    severity: 'high',
    confidence: 'medium',
    source: 'static',
    schema: fn.schema,
    function: signature,
    role: fn.executeRoles.join(', '),
    expected: 'Invoker-security function or no Data API role execution grant',
    observed: `${fn.schema}.${signature} is SECURITY DEFINER`,
    reproduction: {
      command: 'tenantshield scan',
      details: `${fn.schema}.${signature}`,
    },
    remediation:
      'Prefer SECURITY INVOKER, move privileged functions to an unexposed schema, and revoke PUBLIC execution.',
    documentationUrl: `${DOCS_BASE}ts-fn-001`,
  });
}

function truncatePrivilegeRule(ctx: StaticRuleContext): Finding[] {
  const findings: Finding[] = [];
  for (const table of ctx.snapshot.tables) {
    if (table.isForeign || !ctx.snapshot.schemas.includes(table.schema)) continue;
    for (const grant of table.grants) {
      // wave-2b P3 rls G5: a grant to a role that anon/authenticated inherit is an
      // effective Data API grant — TRUNCATE still bypasses RLS through it.
      if (
        !(
          ['public', 'anon', 'authenticated'].includes(grant.role) ||
          (grant.inheritedBy ?? []).length > 0
        ) ||
        !grant.privileges.includes('truncate')
      )
        continue;
      findings.push(
        finding({
          ruleId: 'TS-RLS-010',
          title: 'TRUNCATE privilege bypasses row-level security',
          severity: grant.role === 'authenticated' ? 'high' : 'critical',
          confidence: 'high',
          source: 'static',
          schema: table.schema,
          table: table.name,
          role: grant.role,
          expected: 'TRUNCATE withheld from Data API roles',
          observed: `${grant.role} can TRUNCATE ${table.schema}.${table.name}; PostgreSQL RLS does not filter TRUNCATE`,
          reproduction: reproduction(table, `${grant.role} has TRUNCATE privilege`),
          remediation: `REVOKE TRUNCATE ON TABLE ${table.schema}.${table.name} FROM anon, authenticated, PUBLIC;`,
          documentationUrl: `${DOCS_BASE}ts-rls-010`,
        }),
      );
    }
  }
  return findings;
}

function securityDefinerSearchPathRule(ctx: StaticRuleContext): Finding[] {
  return ctx.snapshot.functions
    .filter((fn) => {
      if (
        !ctx.snapshot.schemas.includes(fn.schema) ||
        (fn.isTrigger &&
          !fn.executeRoles.some((role) => ['public', 'anon', 'authenticated'].includes(role))) ||
        !fn.securityDefiner ||
        !fn.executeRoles.some((role) => ['public', 'anon', 'authenticated'].includes(role))
      )
        return false;
      const setting = fn.proconfig?.find((entry) => /^search_path\s*=/i.test(entry));
      if (!setting) return true;
      // wave-2b P3 fn GAP-5: quoted or differently-cased elements denote different
      // (attacker-creatable) schemas, so elements are compared literally — only an
      // unquoted lowercase `pg_catalog` (and, pre-GAP-2, never pg_temp) is safe.
      // wave-2b P3 fn GAP-2: pg_temp left the allowlist entirely; a SECURITY DEFINER
      // search_path containing pg_temp lets caller-created temp objects shadow
      // unqualified references inside the definer body.
      const rawValue = setting.slice(setting.indexOf('=') + 1).trim();
      const schemas = rawValue
        .split(',')
        .map((schema) => {
          const trimmed = schema.trim();
          // Quoted elements keep their case verbatim; unquoted elements fold to lowercase
          // (PG identifier rules), so "pg_catalog" is safe while "Pg_Catalog" is not.
          return /^"[^"]*"$/.test(trimmed) ? trimmed.slice(1, -1) : trimmed.toLowerCase();
        })
        .filter(Boolean);
      return !(
        schemas.length > 0 &&
        schemas[0] === 'pg_catalog' &&
        schemas.every((schema) => schema === 'pg_catalog')
      );
    })
    .map((fn) =>
      finding({
        ruleId: 'TS-FN-002',
        title: 'SECURITY DEFINER function has an unsafe search_path',
        severity: 'high',
        confidence: 'high',
        source: 'static',
        schema: fn.schema,
        function: `${fn.name}(${fn.identityArguments})`,
        role: fn.executeRoles.join(', '),
        expected: 'Pinned search_path with pg_catalog first and no mutable schemas',
        observed:
          fn.proconfig?.find((entry) => /^search_path\s*=/i.test(entry)) ??
          'search_path is not pinned',
        reproduction: {
          command: 'tenantshield scan',
          details: `${fn.schema}.${fn.name}: inspect proconfig`,
        },
        remediation:
          'Set a safe function search_path of pg_catalog only and schema-qualify application objects; pg_temp in a SECURITY DEFINER path lets caller temp objects shadow references.',
        documentationUrl: `${DOCS_BASE}ts-fn-002`,
      }),
    );
}

function storagePolicyMatchesBucket(
  policy: CatalogTable['policies'][number],
  bucket: { id: string; name: string },
): boolean {
  const expression = `${policy.usingExpression ?? ''} ${policy.checkExpression ?? ''}`;
  if (!/\bbucket_id\b/i.test(expression)) return true;
  const escapeRegex = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const bucketPattern = `(?:['"]${escapeRegex(bucket.id)}['"]|['"]${escapeRegex(bucket.name)}['"])`;
  return (
    new RegExp(`\\bbucket_id\\s*=\\s*${bucketPattern}`, 'i').test(expression) ||
    new RegExp(`\\bbucket_id\\s+in\\s*\\([^)]*${bucketPattern}`, 'i').test(expression) ||
    new RegExp(`\\bbucket_id\\s*=\\s*any\\s*\\([^)]*${bucketPattern}`, 'i').test(expression)
  );
}

function storageExpressionWithoutBucketFilter(expression: string | null): string | null {
  if (!expression) return null;
  const normalized = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  const branches = splitTopLevel(stripOuterParens(normalized), /\bor\b/);
  const filteredBranches = branches
    .map((branch) => {
      const nonBucketTerms = splitTopLevel(stripOuterParens(branch), /\band\b/).filter(
        (term) => !/\bbucket_id\b/i.test(term),
      );
      return nonBucketTerms.join(' and ');
    })
    .filter(Boolean);
  return filteredBranches.length > 0 ? filteredBranches.join(' or ') : null;
}

function isStoragePolicyUnconditional(policy: CatalogTable['policies'][number]): boolean {
  const expressions = [policy.usingExpression, policy.checkExpression].filter(
    (value): value is string => value !== null,
  );
  if (expressions.length === 0) return true;
  return expressions.some((expr) =>
    isExplicitlyUnconditional(storageExpressionWithoutBucketFilter(expr)),
  );
}

/**
 * wave-2b P3 storage GAP A/B: scoping means a BINDING comparison, not mere identity
 * presence. `auth.uid() IS NOT NULL`, uncorrelated `EXISTS (... auth.uid())`, and
 * `storage.foldername(name)[1] = 'public'` (literal) do not bind a row to a caller;
 * `<column> = <identity>` (either order, non-literal other side) and foldername-vs-
 * identity/column do.
 */
function isStorageIdentityBinding(expression: string): boolean {
  const normalized = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  const terms = splitTopLevel(stripOuterParens(normalized), /\band\b/);
  return terms.some((term) => {
    const t = stripOuterParens(term);
    const hasIdentity = REQUEST_IDENTITY_PATTERN.test(t);
    const hasFolder = /storage\.foldername\s*\(/i.test(t);
    if (!hasIdentity && !hasFolder) return false;
    if (isAuthPresenceCheck(t)) return false;
    for (const { index } of topLevelOccurrences(t, /=/)) {
      const left = stripOperandWrappers(t.slice(0, index));
      const right = stripOperandWrappers(t.slice(index + 1));
      const leftIsFolder = /storage\.foldername\s*\(/i.test(left);
      const rightIsFolder = /storage\.foldername\s*\(/i.test(right);
      const leftIsIdentity = REQUEST_IDENTITY_PATTERN.test(left);
      const rightIsIdentity = REQUEST_IDENTITY_PATTERN.test(right);
      const idColumn = /^[a-z_][\w$]*(\.[a-z_][\w$]*)*$/;
      // binding shapes: foldername vs identity, identity vs column reference.
      // foldername vs literal, identity vs identity (self-comparison, tautological),
      // and null/bool/literal operands bind nothing.
      if (leftIsFolder && rightIsIdentity) return true;
      if (rightIsFolder && leftIsIdentity) return true;
      if (leftIsIdentity && idColumn.test(right)) return true;
      if (rightIsIdentity && idColumn.test(left)) return true;
      continue;
    }
    return false;
  });
}

function isStoragePolicyScoped(policy: CatalogTable['policies'][number]): boolean {
  const expressions = [policy.usingExpression, policy.checkExpression].filter(
    (value): value is string => Boolean(value),
  );
  if (expressions.length === 0) return false;
  if (isStoragePolicyUnconditional(policy)) return false;
  return expressions.some((expr) => isStorageIdentityBinding(expr));
}

function storagePolicyRule(ctx: StaticRuleContext): Finding[] {
  const storageTable = ctx.snapshot.tables.find(
    (table) => table.schema === 'storage' && table.name === 'objects',
  );
  if (!storageTable || !ctx.snapshot.storageBuckets) return [];
  const findings: Finding[] = [];
  for (const bucket of ctx.snapshot.storageBuckets) {
    const associated = storageTable.policies.filter(
      (policy) =>
        effectivePolicyRoles(policy).length > 0 && storagePolicyMatchesBucket(policy, bucket),
    );
    // wave-2b P3 storage GAP D: scoping is computed over PERMISSIVE policies. A
    // RESTRICTIVE-only table denies by default (safe); a restrictive policy cannot
    // rescue a permissive-unconditional one from the leak this rule reports.
    const permissive = associated.filter((policy) => policy.permissive);
    const denyByDefault = permissive.length === 0 && associated.length > 0;
    const scopedAny = permissive.some((policy) => isStoragePolicyScoped(policy)) || denyByDefault;
    const isWriteCommand = (policy: CatalogTable['policies'][number]) =>
      ['insert', 'update', 'delete', 'all'].includes(policy.command);
    const unconditionalWrite = associated.some(
      (policy) =>
        policy.permissive && isWriteCommand(policy) && isStoragePolicyUnconditional(policy),
    );
    // wave-2b P3 storage GAP C: on a PUBLIC bucket a write policy without an identity
    // binding (bucket filter plus filler only) lets anyone write; the bucket filter
    // alone is not a boundary.
    const unrestrictedPublicWrite = associated.some(
      (policy) =>
        policy.permissive &&
        isWriteCommand(policy) &&
        !isStorageIdentityBinding(
          `${policy.usingExpression ?? ''} ${policy.checkExpression ?? ''}`,
        ),
    );
    // wave-2b P3 storage GAP F: a public bucket must not rely on storage.objects RLS
    // for downloads at all; any SELECT-ish policy on a public bucket is the mismatch
    // this rule describes, whether scoped, presence-only, or unconditional.
    const publicRlsSelect = associated.some(
      (policy) =>
        policy.permissive && (policy.command === 'select' || policy.command === 'all'),
    );
    const unconditionalAny = associated.some(
      (policy) => policy.permissive && isStoragePolicyUnconditional(policy),
    );
    const publicMismatch =
      bucket.isPublic && (unconditionalWrite || unrestrictedPublicWrite || publicRlsSelect);
    const privateMismatch = !bucket.isPublic && (unconditionalAny || !scopedAny);
    if (publicMismatch || privateMismatch) {
      findings.push(
        finding({
          ruleId: 'TS-STORAGE-001',
          title: 'Storage bucket visibility and object policies are out of sync',
          severity: 'high',
          confidence: associated.length ? 'high' : 'medium',
          source: 'static',
          schema: 'storage',
          table: 'objects',
          policy: associated.map((policy) => policy.name).join(', ') || undefined,
          expected: bucket.isPublic
            ? 'Public bucket downloads without relying on RLS, and owner-scoped write policies'
            : 'Private bucket protected by owner or tenant policy',
          observed: bucket.isPublic
            ? unconditionalWrite
              ? `Public bucket ${bucket.name} permits unconditional object writes/deletes`
              : `Public bucket ${bucket.name} has row-scoped policies that do not restrict public URL downloads`
            : `Private bucket ${bucket.name} lacks an effective owner or tenant boundary`,
          reproduction: reproduction(storageTable, `bucket ${bucket.name} (${bucket.id})`),
          remediation: bucket.isPublic
            ? unconditionalWrite
              ? 'Restrict INSERT, UPDATE, and DELETE policies on storage.objects to authorized owners or service roles.'
              : 'Do not rely on storage.objects RLS to protect downloads from a public bucket; make it private or remove sensitive content.'
            : 'Add a bucket_id-scoped policy that checks auth.uid(), auth.jwt(), or storage.foldername().',
          documentationUrl: `${DOCS_BASE}ts-storage-001`,
        }),
      );
    }
  }
  return findings;
}

function isWrappedInScalarSelect(expression: string, targetIndex: number): boolean {
  const openParens: number[] = [];
  let quote: string | null = null;
  for (let i = 0; i < targetIndex; i += 1) {
    const char = expression[i]!;
    if (quote) {
      if (char === quote) {
        if (expression[i + 1] === quote) i += 1;
        else quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '(') openParens.push(i);
    else if (char === ')') openParens.pop();
  }
  if (quote !== null) return true;
  for (let i = openParens.length - 1; i >= 0; i -= 1) {
    const openIndex = openParens[i]!;
    const closeIndex = balancedGroupEnd(expression, openIndex);
    const subquery =
      closeIndex >= 0
        ? expression.slice(openIndex + 1, closeIndex)
        : expression.slice(openIndex + 1);
    if (
      /^\s*select\b/i.test(subquery) &&
      topLevelOccurrences(subquery, /\b(?:from|where|join)\b/i).length === 0
    ) {
      return true;
    }
  }
  return false;
}

function performanceRules(ctx: StaticRuleContext): Finding[] {
  const findings: Finding[] = [];
  for (const table of ctx.snapshot.tables.filter(
    (candidate) =>
      ctx.snapshot.schemas.includes(candidate.schema) &&
      candidate.rlsEnabled &&
      !candidate.isForeign,
  )) {
    const resource = ctx.resourceFor(table);
    const tenantColumn = resource?.tenantColumn;
    for (const policy of table.policies) {
      if (
        effectivePolicyRoles(policy).length === 0 ||
        activePolicyPairs(table, policy).length === 0
      )
        continue;
      const expressions = [policy.usingExpression, policy.checkExpression].filter(
        (value): value is string => Boolean(value),
      );
      const slowAuth = expressions.some((expression) =>
        [...expression.matchAll(/auth\s*\.\s*(?:uid|jwt)\s*\(/gi)].some(
          (match) => match.index !== undefined && !isWrappedInScalarSelect(expression, match.index),
        ),
      );
      if (slowAuth)
        findings.push(
          finding({
            ruleId: 'TS-PERF-001',
            title: 'RLS auth helper is not wrapped for initPlan reuse',
            severity: 'medium',
            confidence: 'high',
            source: 'static',
            schema: table.schema,
            table: table.name,
            policy: policy.name,
            expected: '(select auth.uid()) or (select auth.jwt()) in policy expressions',
            observed: 'Policy calls auth.uid() or auth.jwt() per row',
            reproduction: reproduction(table, `policy ${policy.name}`),
            remediation:
              'Wrap auth.uid() and auth.jwt() calls in scalar SELECT expressions so PostgreSQL can evaluate them once per statement.',
            documentationUrl: `${DOCS_BASE}ts-perf-001`,
          }),
        );
    }
    const inferredTenant =
      tenantColumn ??
      table.policies
        .flatMap((policy) => [policy.usingExpression, policy.checkExpression])
        .filter((value): value is string => Boolean(value))
        .map((expression) => {
          // Normalize quoted identifiers ("auth"."uid"(), "tenant_id") before matching.
          const normalized = expression.replace(/"([^"]+)"/g, '$1');
          // Tenant-column inference: optional schema/table prefix, bare names included
          // (G1: the old [a-z_][\w$]* prefix made bare tenant_id/org_id unmatchable),
          // and both operand orders (G2: auth.uid() = col as well as col = auth.uid()).
          const tenantName = '(?:[a-z_][\\w$]*_)?(?:tenant|org(?:anization)?)(?:_id)?';
          return (
            normalized.match(
              new RegExp(`\\b(${tenantName})\\s*=\\s*(?:\\(\\s*select\\s+)?auth\\s*\\.`, 'i'),
            )?.[1] ??
            normalized.match(
              new RegExp(
                `(?:\\(\\s*select\\s+)?auth\\s*\\.\\s*uid\\s*\\(\\s*\\)\\)?\\s*=[^=]*?\\b(${tenantName})\\b`,
                'i',
              ),
            )?.[1]
          );
        })
        .find(Boolean);
    if (
      inferredTenant &&
      !(table.indexes ?? []).some(
        (index) => index.columns[0]?.toLowerCase() === inferredTenant.toLowerCase(),
      )
    ) {
      findings.push(
        finding({
          ruleId: 'TS-PERF-002',
          title: 'Tenant policy column has no leading index',
          severity: 'low',
          confidence: tenantColumn ? 'high' : 'medium',
          source: 'static',
          schema: table.schema,
          table: table.name,
          expected: `Index beginning with ${inferredTenant}`,
          observed: 'No valid index has the tenant column as its leading key',
          reproduction: reproduction(table, `inspect indexes for ${inferredTenant}`),
          remediation: `Create an index on ${table.schema}.${table.name} (${inferredTenant}) or a composite index with this column first.`,
          documentationUrl: `${DOCS_BASE}ts-perf-002`,
        }),
      );
    }
  }
  return findings;
}

/**
 * wave-2b P3 view G1/G4: one finding per exposed role (actionable remediation), and the
 * privilege set drives the wording — write-only grants on a definer view execute writes
 * with owner privileges and bypass base-table RLS just like SELECT does.
 */
function definerViewFinding(
  view: CatalogView,
  role: string,
  privileges: readonly string[],
): Finding {
  const hasSelect = privileges.includes('select');
  const grantLabel = privileges.join('/').toUpperCase();
  return finding({
    ruleId: 'TS-VIEW-001',
    title: view.isMaterialized
      ? 'Exposed materialized view bypasses row-level security'
      : 'Exposed view runs with definer privileges',
    severity: 'high',
    confidence: 'high',
    source: 'static',
    schema: view.schema,
    table: view.name,
    role,
    operation: hasSelect
      ? 'select'
      : ((privileges.find((p) => p !== 'select') ?? 'insert') as 'insert' | 'update' | 'delete'),
    expected: view.isMaterialized
      ? 'No Data API SELECT grant on materialized views'
      : hasSelect
        ? 'security_invoker=true or no Data API SELECT grant'
        : 'No Data API write grants on definer views',
    observed: view.isMaterialized
      ? 'Granted materialized view caches owner-query rows and does not enforce PostgreSQL RLS'
      : hasSelect
        ? 'Granted view uses its owner privileges and can bypass underlying RLS'
        : `Granted view lets ${grantLabel} execute with owner privileges, bypassing base-table RLS`,
    reproduction: {
      command: 'tenantshield scan',
      details: view.isMaterialized
        ? `${view.schema}.${view.name}: inspect materialized view SELECT grants`
        : `${view.schema}.${view.name}: inspect security_invoker and ${grantLabel} grants`,
    },
    remediation: view.isMaterialized
      ? `REVOKE SELECT ON MATERIALIZED VIEW ${view.schema}.${view.name} FROM ${role}, PUBLIC; or move it to an unexposed schema.`
      : hasSelect
        ? `Set security_invoker=true on PostgreSQL 15+ or revoke Data API access (${role}) and move the view to an unexposed schema.`
        : `REVOKE ${grantLabel} ON ${view.isMaterialized ? 'MATERIALIZED VIEW' : 'VIEW'} ${view.schema}.${view.name} FROM ${role}; or move the view to an unexposed schema.`,
    documentationUrl: `${DOCS_BASE}ts-view-001`,
  });
}

/** wave-2b P3 view G3: every public-resource suppression leaves an info trail. */
function suppressedViewFinding(view: CatalogView, roles: readonly string[]): Finding {
  return finding({
    ruleId: 'TS-VIEW-001',
    title: 'Definer view suppressed by public resource config',
    severity: 'info',
    confidence: 'high',
    source: 'static',
    schema: view.schema,
    table: view.name,
    role: roles.join(', '),
    expected: 'Suppression by a public:true resource is reviewed, not silent',
    observed: `Config resource for ${view.schema}.${view.name} declares public: true, suppressing the definer-view finding for roles ${roles.join(', ')}`,
    reproduction: {
      command: 'tenantshield scan',
      details: `${view.schema}.${view.name}: review the public: true resource declaration`,
    },
    remediation:
      'Verify the public: true resource is intentional; a stale or mistyped declaration silently downgrades RLS coverage.',
    documentationUrl: `${DOCS_BASE}ts-view-001`,
  });
}

type StaticRuleContext = {
  snapshot: CatalogSnapshot;
  config: TenantShieldConfig;
  resourceFor: (resource: {
    schema: string;
    name: string;
  }) => ReturnType<typeof configuredResource>;
  hasDataApiAccess: (table: CatalogTable) => boolean;
};

type StaticRule = { id: string; check: (ctx: StaticRuleContext) => Finding[] };

function scannableTables(ctx: StaticRuleContext): CatalogTable[] {
  return ctx.snapshot.tables.filter(
    (table) =>
      ctx.snapshot.schemas.includes(table.schema) &&
      !ctx.resourceFor(table)?.public &&
      ctx.hasDataApiAccess(table),
  );
}

function policyScanTables(ctx: StaticRuleContext): CatalogTable[] {
  return scannableTables(ctx).filter((table) => !table.isForeign && table.rlsEnabled);
}

function expectedRolesFor(ctx: StaticRuleContext, table: CatalogTable): ReadonlySet<string> {
  const expectedRoles = new Set<string>();
  const resource = ctx.resourceFor(table);
  if (resource) {
    expectedRoles.add(ctx.config.identities[resource.ownerIdentity]!.role);
    expectedRoles.add(ctx.config.identities[resource.foreignIdentity]!.role);
  } else {
    expectedRoles.add('authenticated');
  }
  return expectedRoles;
}

function bypassRule(ctx: StaticRuleContext): Finding[] {
  const bypass = bypassFinding(ctx.snapshot);
  return bypass ? [bypass] : [];
}

function exposedForeignTableRule(ctx: StaticRuleContext): Finding[] {
  return scannableTables(ctx)
    .filter((table) => table.isForeign)
    .map((table) => exposedForeignTableFinding(table));
}

function rlsDisabledRule(ctx: StaticRuleContext): Finding[] {
  return scannableTables(ctx)
    .filter((table) => !table.isForeign && !table.rlsEnabled)
    .map((table) => rlsDisabledFinding(table));
}

function ownerBypassRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx)
    .filter((table) => !table.rlsForced && (table.ownerRoles ?? []).length > 0)
    .map((table) => ownerBypassFinding(table, table.ownerRoles ?? []));
}

function missingPolicyRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) => missingPolicyFindings(table));
}

function unconditionalPolicyRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) =>
    unconditionalPolicyFindings(table, ctx.resourceFor(table)?.tenantColumn),
  );
}

function unintendedRoleRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) =>
    unintendedRoleFindings(table, expectedRolesFor(ctx, table)),
  );
}

function userEditableMetadataRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) => userEditableMetadataFindings(table));
}

function deprecatedAuthHelperRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) => deprecatedAuthHelperFindings(table));
}

function missingWriteCheckRule(ctx: StaticRuleContext): Finding[] {
  return policyScanTables(ctx).flatMap((table) => missingWriteCheckFindings(table));
}

function definerViewRule(ctx: StaticRuleContext): Finding[] {
  const findings: Finding[] = [];
  for (const view of ctx.snapshot.views) {
    if (view.securityInvoker) continue;
    // wave-2b P3 view G2: exposed schemas plus schemas the catalog flagged as
    // Data-API-reachable but unscanned (anon/authenticated USAGE); anything else is
    // captured-but-unreachable and stays silent (unit-tested scoping).
    if (
      !ctx.snapshot.schemas.includes(view.schema) &&
      !(ctx.snapshot.unscannedViewSchemas ?? []).includes(view.schema)
    )
      continue;
    // wave-2b P3 view G2: views are scanned regardless of exposedSchemas — a definer view
    // with Data API grants is reachable wherever those roles hold schema USAGE, and the
    // catalog now captures it (the old schema filter hid the blind spot entirely).
    const grantsByRole = new Map<string, Set<string>>();
    for (const grant of view.grants) {
      const dataApi = grant.privileges.filter((privilege) =>
        ['select', 'insert', 'update', 'delete'].includes(privilege),
      );
      if (dataApi.length === 0) continue;
      // wave-2d strict-review R2: a grant to a role the Data API roles inherit is an
      // effective grant (same class as TS-RLS-010's inheritedBy).
      for (const role of [grant.role, ...(grant.inheritedBy ?? [])]) {
        if (!['public', 'anon', 'authenticated'].includes(role)) continue;
        const set = grantsByRole.get(role) ?? new Set<string>();
        dataApi.forEach((privilege) => set.add(privilege));
        grantsByRole.set(role, set);
      }
    }
    if (grantsByRole.size === 0) continue;
    if (ctx.resourceFor(view)?.public) {
      findings.push(suppressedViewFinding(view, [...grantsByRole.keys()].sort()));
      continue;
    }
    for (const role of [...grantsByRole.keys()].sort()) {
      findings.push(definerViewFinding(view, role, [...grantsByRole.get(role)!].sort()));
    }
  }
  return findings;
}

function securityDefinerRule(ctx: StaticRuleContext): Finding[] {
  return ctx.snapshot.functions
    .filter(
      (fn) =>
        ctx.snapshot.schemas.includes(fn.schema) &&
        fn.securityDefiner &&
        !fn.isTrigger &&
        fn.executeRoles.some((role) => ['public', 'anon', 'authenticated'].includes(role)),
    )
    .map((fn) => securityDefinerFinding(fn));
}

const STATIC_RULES: ReadonlyArray<StaticRule> = [
  { id: 'TS-RLS-010', check: truncatePrivilegeRule },
  { id: 'TS-FN-002', check: securityDefinerSearchPathRule },
  { id: 'TS-STORAGE-001', check: storagePolicyRule },
  { id: 'TS-PERF-001/002', check: performanceRules },
  { id: 'TS-RLS-006', check: bypassRule },
  { id: 'TS-FT-001', check: exposedForeignTableRule },
  { id: 'TS-RLS-001', check: rlsDisabledRule },
  { id: 'TS-RLS-007', check: ownerBypassRule },
  { id: 'TS-RLS-002', check: missingPolicyRule },
  { id: 'TS-RLS-003', check: unconditionalPolicyRule },
  { id: 'TS-RLS-004', check: unintendedRoleRule },
  { id: 'TS-RLS-008', check: userEditableMetadataRule },
  { id: 'TS-RLS-009', check: deprecatedAuthHelperRule },
  { id: 'TS-RLS-005', check: missingWriteCheckRule },
  { id: 'TS-VIEW-001', check: definerViewRule },
  { id: 'TS-FN-001', check: securityDefinerRule },
];

export function runStaticRules(snapshot: CatalogSnapshot, config: TenantShieldConfig): Finding[] {
  const context: StaticRuleContext = {
    snapshot,
    config,
    resourceFor: (resource) => configuredResource(config, resource),
    hasDataApiAccess: hasDataApiTableAccess,
  };
  return STATIC_RULES.flatMap((rule) => rule.check(context)).sort((a, b) =>
    a.fingerprint.localeCompare(b.fingerprint),
  );
}

export type {
  CatalogFunction,
  CatalogSnapshot,
  CatalogTable,
  CatalogView,
} from '@tenantshield/catalog';
