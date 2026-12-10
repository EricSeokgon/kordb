import fs from "node:fs";

function readAuditEntries(logPath) {
  if (!logPath || !fs.existsSync(logPath)) return [];
  return fs
    .readFileSync(logPath, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function getFlag(argv, name, fallback = null) {
  const idx = argv.indexOf(name);
  return idx !== -1 && argv[idx + 1] ? argv[idx + 1] : fallback;
}

/**
 * 감사 로그 검증·조회·검색·통계 CLI 핸들러
 * - kordb audit verify
 * - kordb audit tail [--limit 20]
 * - kordb audit search [--status BLOCKED|ALLOWED] [--actor <name>] [--role <role>] [--action <action>] [--limit 50]
 * - kordb audit stats
 */
export function runAuditCommand(args = [], { auditLogger }) {
  const sub = args[0] || "verify";
  const rest = args.slice(1);

  if (sub === "verify") {
    return auditLogger.verify();
  }

  const entries = readAuditEntries(auditLogger?.logPath);

  if (sub === "tail") {
    const limit = Math.max(1, Number(getFlag(rest, "--limit", "20")) || 20);
    return {
      totalEntries: entries.length,
      showing: Math.min(limit, entries.length),
      entries: entries.slice(-limit),
    };
  }

  if (sub === "search") {
    const status = getFlag(rest, "--status");
    const actor = getFlag(rest, "--actor");
    const role = getFlag(rest, "--role");
    const action = getFlag(rest, "--action");
    const limit = Math.max(1, Number(getFlag(rest, "--limit", "50")) || 50);

    const filtered = entries.filter((e) => {
      if (status && String(e.status).toUpperCase() !== status.toUpperCase()) return false;
      if (actor && e.actor !== actor) return false;
      if (role && e.role !== role) return false;
      if (action && String(e.action).toUpperCase() !== action.toUpperCase()) return false;
      return true;
    });

    return {
      matched: filtered.length,
      filters: { status, actor, role, action },
      entries: filtered.slice(-limit),
    };
  }

  if (sub === "stats") {
    const byStatus = {};
    const byAction = {};
    const byActor = {};
    const blockReasons = {};
    let totalMaskedColumns = 0;

    for (const e of entries) {
      byStatus[e.status] = (byStatus[e.status] || 0) + 1;
      byAction[e.action] = (byAction[e.action] || 0) + 1;
      byActor[e.actor] = (byActor[e.actor] || 0) + 1;
      if (e.status === "BLOCKED" && e.reason) {
        blockReasons[e.reason] = (blockReasons[e.reason] || 0) + 1;
      }
      if (Array.isArray(e.maskedColumns)) {
        totalMaskedColumns += e.maskedColumns.length;
      }
    }

    return {
      integrity: auditLogger.verify(),
      totalEntries: entries.length,
      byStatus,
      byAction,
      byActor,
      blockReasons,
      totalMaskedColumns,
    };
  }

  throw new Error("사용법: kordb audit <verify|tail [--limit 20]|search [--status BLOCKED] [--actor <name>] [--role <role>]|stats>");
}
