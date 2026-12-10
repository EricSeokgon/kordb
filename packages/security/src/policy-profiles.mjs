/**
 * 환경별 제로트러스트 보안 정책 프로필 (strict_prod / staging_analyst / dev_sandbox)
 * - strict_prod 프로필은 운영 DB 보호를 위해 DDL/다중문장/파일I/O 차단 및 사람 승인 강제를 불변으로 보장합니다.
 */
export const BUILTIN_POLICY_PROFILES = {
  strict_prod: {
    description: "운영(Production) DB용 최고 수준 제로트러스트 프로필 (최대 50행, 분당 30회, 쓰기 전면 차단/승인 필수)",
    overrides: {
      max_rows: 50,
      timeout_ms: 5000,
      rate_limit: { max_queries_per_minute: 30, max_consecutive_blocks: 3, cooldown_ms: 60_000 },
      extra_deny_columns: ["*.rrn", "*.password_hash", "*.card_number", "*.bank_account"],
      ast_firewall: {
        block_multi_statement: true,
        block_ddl: true,
        block_system_catalogs: true,
        block_file_io: true,
      },
      require_human_approval: true,
    },
  },
  staging_analyst: {
    description: "스테이징(Staging) 분석용 균형 프로필 (최대 200행, 분당 60회, PII 마스킹 기본 활성)",
    overrides: {
      max_rows: 200,
      timeout_ms: 8000,
      rate_limit: { max_queries_per_minute: 60, max_consecutive_blocks: 5, cooldown_ms: 30_000 },
      extra_deny_columns: ["*.password_hash", "*.rrn"],
    },
  },
  dev_sandbox: {
    description: "개발(Dev) 샌드박스 프로필 (최대 500행, 분당 120회, AST 방화벽·PII 보호 유지)",
    overrides: {
      max_rows: 500,
      timeout_ms: 15000,
      rate_limit: { max_queries_per_minute: 120, max_consecutive_blocks: 10, cooldown_ms: 10_000 },
      extra_deny_columns: ["*.password_hash"],
    },
  },
};

export function listPolicyProfiles() {
  return Object.entries(BUILTIN_POLICY_PROFILES).map(([name, meta]) => ({
    profile: name,
    description: meta.description,
    max_rows: meta.overrides.max_rows,
    rate_limit: meta.overrides.rate_limit,
  }));
}

/**
 * 기본 정책에 환경별 프로필을 안전하게 병합합니다.
 * - strict_prod에서는 기존보다 max_rows를 늘리거나 핵심 방화벽을 약화시킬 수 없습니다(단조 강화).
 */
export function applyPolicyProfile(basePolicy, profileName) {
  const profile = BUILTIN_POLICY_PROFILES[profileName];
  if (!profile) {
    throw new Error(`알 수 없는 보안 정책 프로필입니다: ${profileName} (가능: ${Object.keys(BUILTIN_POLICY_PROFILES).join(", ")})`);
  }
  const ov = profile.overrides;
  const roles = {};

  for (const [roleName, roleCfg] of Object.entries(basePolicy.roles || {})) {
    const mergedDeny = Array.from(new Set([...(roleCfg.deny_columns || []), ...(ov.extra_deny_columns || [])]));
    const nextMaxRows =
      profileName === "strict_prod"
        ? Math.min(roleCfg.max_rows ?? ov.max_rows, ov.max_rows)
        : ov.max_rows;

    roles[roleName] = {
      ...roleCfg,
      max_rows: nextMaxRows,
      timeout_ms: ov.timeout_ms ?? roleCfg.timeout_ms,
      deny_columns: mergedDeny,
      rate_limit: { ...(roleCfg.rate_limit || {}), ...(ov.rate_limit || {}) },
      require_human_approval: ov.require_human_approval ?? roleCfg.require_human_approval,
      ast_firewall: {
        ...(roleCfg.ast_firewall || {}),
        ...(ov.ast_firewall || {}),
      },
    };
  }

  return {
    ...basePolicy,
    active_profile: profileName,
    roles,
  };
}
