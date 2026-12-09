import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const GENESIS_HASH = "0".repeat(64);

/**
 * SHA-256 해시 체인 기반 변조 방지 감사 로그
 */
export class AuditLogger {
  constructor(logPath) {
    this.logPath = logPath;
  }

  _hashEntry(prevHash, payload) {
    return crypto
      .createHash("sha256")
      .update(prevHash + "|" + JSON.stringify(payload))
      .digest("hex");
  }

  _getLastHash() {
    if (!fs.existsSync(this.logPath)) return GENESIS_HASH;
    const lines = fs.readFileSync(this.logPath, "utf8").trim().split("\n").filter(Boolean);
    if (lines.length === 0) return GENESIS_HASH;
    return JSON.parse(lines[lines.length - 1]).hash;
  }

  record({ actor, role, action, sql, status, rowCount = 0, maskedColumns = [], reason = null }) {
    fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
    const prevHash = this._getLastHash();
    const payload = {
      timestamp: new Date().toISOString(),
      actor,
      role,
      action,
      sqlHash: crypto.createHash("sha256").update(sql || "").digest("hex"),
      status,
      rowCount,
      maskedColumns,
      reason,
    };
    const hash = this._hashEntry(prevHash, payload);
    const record = { prevHash, hash, ...payload };
    fs.appendFileSync(this.logPath, JSON.stringify(record) + "\n", "utf8");
    return record;
  }

  verify() {
    if (!fs.existsSync(this.logPath)) {
      return { valid: true, totalEntries: 0, brokenAt: null };
    }
    const lines = fs.readFileSync(this.logPath, "utf8").trim().split("\n").filter(Boolean);
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < lines.length; i++) {
      const entry = JSON.parse(lines[i]);
      const { prevHash, hash, ...payload } = entry;
      if (prevHash !== expectedPrev) {
        return { valid: false, totalEntries: lines.length, brokenAt: i };
      }
      const recomputed = this._hashEntry(prevHash, payload);
      if (recomputed !== hash) {
        return { valid: false, totalEntries: lines.length, brokenAt: i };
      }
      expectedPrev = hash;
    }
    return { valid: true, totalEntries: lines.length, brokenAt: null };
  }
}
