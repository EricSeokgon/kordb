import net from "node:net";
import { spawn } from "node:child_process";

function assertSafeHost(val, label) {
  if (!val || typeof val !== "string" || !/^[a-zA-Z0-9._-]+$/.test(val)) {
    throw new Error(`[SECURITY] 허용되지 않은 SSH ${label} 형식입니다: ${val}`);
  }
  return val;
}

function assertSafePort(port, label) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`[SECURITY] 유효하지 않은 ${label} 포트입니다: ${port}`);
  }
  return n;
}

/**
 * 로컬 루프백(127.0.0.1)의 비어 있는 임시 포트 할당
 */
export function findFreeLocalPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

/**
 * 제로트러스트 OpenSSH 로컬 포트 포워딩 인자 생성
 * - 127.0.0.1 바인딩 강제 (외부 네트워크 노출 원천 차단)
 * - BatchMode=yes, ExitOnForwardFailure=yes, StrictHostKeyChecking 적용
 */
export function buildSshArgs(tunnelConfig, localPort, targetHost, targetPort) {
  const bastionHost = assertSafeHost(tunnelConfig.bastion_host || tunnelConfig.host, "bastion_host");
  const bastionUser = assertSafeHost(tunnelConfig.user, "user");
  const bastionPort = assertSafePort(tunnelConfig.bastion_port || tunnelConfig.port || 22, "bastion_port");
  const remoteHost = assertSafeHost(targetHost, "target_host");
  const remotePort = assertSafePort(targetPort, "target_port");
  const bindPort = assertSafePort(localPort, "local_port");

  const strictMode = tunnelConfig.strict_host_key_checking || "accept-new";
  if (!["yes", "accept-new"].includes(strictMode)) {
    throw new Error(`[SECURITY] 허용되지 않은 StrictHostKeyChecking 값입니다: ${strictMode}`);
  }

  const args = [
    "-N",
    "-T",
    "-o", "BatchMode=yes",
    "-o", "ExitOnForwardFailure=yes",
    "-o", `StrictHostKeyChecking=${strictMode}`,
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-p", String(bastionPort),
    "-L", `127.0.0.1:${bindPort}:${remoteHost}:${remotePort}`,
  ];

  if (tunnelConfig.private_key_path) {
    args.push("-i", String(tunnelConfig.private_key_path));
  }
  if (tunnelConfig.known_hosts_path) {
    args.push("-o", `UserKnownHostsFile=${tunnelConfig.known_hosts_path}`);
  }

  args.push(`${bastionUser}@${bastionHost}`);
  return args;
}

/**
 * 사내 Bastion 경유 DB 접속을 위한 제로트러스트 SSH 터널 매니저
 */
export class SshTunnelManager {
  constructor({ spawnFn = spawn, findPortFn = findFreeLocalPort } = {}) {
    this.spawnFn = spawnFn;
    this.findPortFn = findPortFn;
    this.activeTunnels = new Map();
  }

  async openTunnel(alias, source) {
    const cfg = source.ssh_tunnel;
    if (!cfg) return null;

    const targetHost = source.host || "127.0.0.1";
    const defaultPorts = { postgres: 5432, postgresql: 5432, mysql: 3306, mariadb: 3306, oracle: 1521, mssql: 1433, sqlserver: 1433, tibero: 8629 };
    const targetPort = source.port || defaultPorts[(source.type || "").toLowerCase()] || 5432;
    const localPort = cfg.local_port ? assertSafePort(cfg.local_port, "local_port") : await this.findPortFn();
    const args = buildSshArgs(cfg, localPort, targetHost, targetPort);

    const proc = this.spawnFn("ssh", args, { stdio: "ignore", windowsHide: true });
    const tunnel = {
      alias,
      localHost: "127.0.0.1",
      localPort,
      targetHost,
      targetPort,
      args,
      proc,
      closed: false,
    };
    this.activeTunnels.set(alias, tunnel);
    return tunnel;
  }

  closeTunnel(alias) {
    const t = this.activeTunnels.get(alias);
    if (!t || t.closed) return;
    t.closed = true;
    try {
      t.proc?.kill?.();
    } catch {}
    this.activeTunnels.delete(alias);
  }

  closeAll() {
    for (const alias of [...this.activeTunnels.keys()]) {
      this.closeTunnel(alias);
    }
  }
}
