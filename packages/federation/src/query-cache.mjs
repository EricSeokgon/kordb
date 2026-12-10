/**
 * PII 마스킹 및 비신뢰 래핑이 완료된 결과만 보관하는 TTL 기반 안전 쿼리 캐시
 * - 원본(미마스킹) 데이터는 절대 캐시하지 않습니다.
 * - 역할(role) 단위로 키를 분리하여 권한 상승 유출을 방지합니다.
 * - 쓰기 승인 커밋 시 invalidateAll()로 즉시 무효화합니다.
 */
export class SafeQueryCache {
  constructor({ ttlMs = 15_000, maxEntries = 100, nowFn = () => Date.now() } = {}) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this.nowFn = nowFn;
    this.store = new Map();
    this.hits = 0;
    this.misses = 0;
  }

  _makeKey(role, sql) {
    const normalizedSql = String(sql || "").trim().replace(/\s+/g, " ");
    return `${role}::${normalizedSql}`;
  }

  get(role, sql) {
    const key = this._makeKey(role, sql);
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }
    if (this.nowFn() > entry.expiresAt) {
      this.store.delete(key);
      this.misses += 1;
      return null;
    }
    this.hits += 1;
    return entry.value;
  }

  set(role, sql, safeResult) {
    const key = this._makeKey(role, sql);
    if (this.store.size >= this.maxEntries && !this.store.has(key)) {
      const oldestKey = this.store.keys().next().value;
      this.store.delete(oldestKey);
    }
    this.store.set(key, {
      value: safeResult,
      expiresAt: this.nowFn() + this.ttlMs,
    });
  }

  invalidateAll() {
    this.store.clear();
  }

  stats() {
    return {
      size: this.store.size,
      hits: this.hits,
      misses: this.misses,
      ttlMs: this.ttlMs,
    };
  }
}
