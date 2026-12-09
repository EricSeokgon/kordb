import fs from "node:fs";
import path from "node:path";

/**
 * MCP 프로세스와 kordb ui 프로세스 간 Human-in-the-Loop 승인 티켓을 공유하는
 * 크로스-프로세스 영속 저장소 (.kordb/tickets.json)
 */
export class TicketStore {
  constructor(filePath = path.resolve(".kordb/tickets.json")) {
    this.filePath = path.resolve(filePath);
    this._ensureDir();
  }

  _ensureDir() {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
  }

  _readAll() {
    if (!fs.existsSync(this.filePath)) return [];
    try {
      const raw = fs.readFileSync(this.filePath, "utf8").trim();
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  _writeAll(tickets) {
    this._ensureDir();
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(tickets, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    try {
      fs.renameSync(tmpPath, this.filePath);
    } catch {
      // Windows에서 대상 파일이 일시 잠긴 경우 덮어쓰기 폴백
      fs.copyFileSync(tmpPath, this.filePath);
      try {
        fs.unlinkSync(tmpPath);
      } catch {}
    }
  }

  list() {
    return this._readAll().slice().reverse();
  }

  get(ticketId) {
    return this._readAll().find((t) => t.ticketId === ticketId) ?? null;
  }

  upsert(ticket) {
    const all = this._readAll();
    const idx = all.findIndex((t) => t.ticketId === ticket.ticketId);
    if (idx === -1) all.push(ticket);
    else all[idx] = ticket;
    this._writeAll(all);
    return ticket;
  }

  updateStatus(ticketId, patch) {
    const all = this._readAll();
    const idx = all.findIndex((t) => t.ticketId === ticketId);
    if (idx === -1) return null;
    all[idx] = { ...all[idx], ...patch };
    this._writeAll(all);
    return all[idx];
  }

  /**
   * 다른 프로세스(MCP 서버 등)가 티켓 파일을 갱신할 때 실시간 감지
   * Windows/Linux 모두 안정적으로 동작하도록 경량 mtime 폴링 + 파일 존재 감시 결합
   */
  watch(onChange, intervalMs = 300) {
    let lastSignature = this._signature();
    const timer = setInterval(() => {
      const sig = this._signature();
      if (sig !== lastSignature) {
        lastSignature = sig;
        try {
          onChange(this.list());
        } catch {}
      }
    }, intervalMs);
    if (typeof timer.unref === "function") timer.unref();
    return () => clearInterval(timer);
  }

  _signature() {
    if (!fs.existsSync(this.filePath)) return "missing";
    try {
      const st = fs.statSync(this.filePath);
      return `${st.mtimeMs}:${st.size}`;
    } catch {
      return "err";
    }
  }
}
