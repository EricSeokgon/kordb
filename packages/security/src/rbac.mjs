import { SecurityViolationError } from "./firewall.mjs";

function globMatch(pattern, target) {
  const regex = new RegExp("^" + pattern.replace(/\./g, "\\.").replace(/\*/g, ".*") + "$", "i");
  return regex.test(target);
}

/**
 * 테이블·가상 뷰 화이트리스트 및 민감 컬럼 블랙리스트 RBAC 검증
 * SELECT 투영 컬럼뿐만 아니라 WHERE/ORDER BY/GROUP BY/HAVING 내 사이드채널 참조까지 차단합니다.
 */
export function assertRbacPermissions(analysis, rolePolicy) {
  const allowViews = rolePolicy.allow_views || [];
  const denyColumns = rolePolicy.deny_columns || [];

  for (const view of analysis.referencedViews) {
    const allowed = allowViews.some((pat) => globMatch(pat, view));
    if (!allowed) {
      throw new SecurityViolationError(
        "VIEW_ACCESS_DENIED",
        `가상 뷰 또는 테이블 '${view}'에 대한 접근 권한이 없습니다.`
      );
    }
  }

  const candidateCols = new Set([
    ...(analysis.selectedColumns || []),
    ...(analysis.referencedIdentifiers || []),
  ]);

  for (const colExpr of candidateCols) {
    if (!colExpr || colExpr === "*") continue;
    const bareCol = colExpr.includes(".") ? colExpr.split(".").pop() : colExpr;
    const checkTargets = analysis.referencedViews.length > 0
      ? analysis.referencedViews.map((v) => `${v}.${bareCol}`)
      : [bareCol];

    for (const fullCol of checkTargets) {
      const denied = denyColumns.some((pat) => globMatch(pat, fullCol) || globMatch(pat, bareCol));
      if (denied) {
        throw new SecurityViolationError(
          "COLUMN_ACCESS_DENIED",
          `민감 컬럼 '${bareCol}'은(는) 현재 역할에서 조회·조건 참조가 금지되어 있습니다.`
        );
      }
    }
  }
}
