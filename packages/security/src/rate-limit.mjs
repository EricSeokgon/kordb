import { SecurityViolationError } from "./firewall.mjs";

/**
 * 제로트러스트 AI 에이전트 폭주 방지용 슬라이딩 윈도우 속도 제한기 & 연속 차단 서킷 브레이커
 * - 액터(에이전트/사용자)별 분당 쿼리 수 제한 (RATE_LIMIT_EXCEEDED)
 * - 연속 보안 정책 위반 시 임시 차단 서킷 브레이커 (CIRCUIT_BREAKER_OPEN)
 */
export class QueryRateLimiter {
  constructor({
    maxQueriesPerMinute = 60,
    maxConsecutiveBlocks = 5,
    cooldownMs = 30_000,
    nowFn = () => Date.now(),
  } = {}) {
    this.defaults = {
      maxQueriesPerMinute,
      maxConsecutiveBlocks,
      cooldownMs,
    };
    this.nowFn = nowFn;
    this.history = new Map();
    this.blockState = new Map();
  }

  _resolveLimits(override = null) {
    return {
      maxQueriesPerMinute: override?.max_queries_per_minute ?? override?.maxQueriesPerMinute ?? this.defaults.maxQueriesPerMinute,
      maxConsecutiveBlocks: override?.max_consecutive_blocks ?? override?.maxConsecutiveBlocks ?? this.defaults.maxConsecutiveBlocks,
      cooldownMs: override?.cooldown_ms ?? override?.cooldownMs ?? this.defaults.cooldownMs,
    };
  }

  check(actor = "unknown", override = null) {
    const now = this.nowFn();
    const limits = this._resolveLimits(override);

    const state = this.blockState.get(actor);
    if (state?.openUntil && now < state.openUntil) {
      const remainSec = Math.ceil((state.openUntil - now) / 1000);
      throw new SecurityViolationError(
        "CIRCUIT_BREAKER_OPEN",
        `연속 보안 정책 위반으로 '${actor}'의 쿼리가 ${remainSec}초 동안 임시 차단되었습니다.`
      );
    }
    if (state?.openUntil && now >= state.openUntil) {
      this.blockState.delete(actor);
    }

    const windowStart = now - 60_000;
    const timestamps = (this.history.get(actor) || []).filter((ts) => ts > windowStart);
    if (timestamps.length >= limits.maxQueriesPerMinute) {
      throw new SecurityViolationError(
        "RATE_LIMIT_EXCEEDED",
        `분당 최대 쿼리 허용량(${limits.maxQueriesPerMinute}회)을 초과했습니다: actor=${actor}`
      );
    }
    timestamps.push(now);
    this.history.set(actor, timestamps);
    return { remaining: limits.maxQueriesPerMinute - timestamps.length };
  }

  recordSuccess(actor = "unknown") {
    this.blockState.delete(actor);
  }

  recordBlock(actor = "unknown", override = null) {
    const now = this.nowFn();
    const limits = this._resolveLimits(override);
    const prev = this.blockState.get(actor) || { consecutive: 0, openUntil: 0 };
    const consecutive = prev.consecutive + 1;
    const openUntil = consecutive >= limits.maxConsecutiveBlocks ? now + limits.cooldownMs : 0;
    this.blockState.set(actor, { consecutive, openUntil });
    return { consecutive, circuitOpen: openUntil > 0 };
  }

  reset(actor = null) {
    if (actor) {
      this.history.delete(actor);
      this.blockState.delete(actor);
    } else {
      this.history.clear();
      this.blockState.clear();
    }
  }
}
