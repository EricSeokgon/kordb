import path from "node:path";
import { SecretVault } from "../../core/src/index.mjs";

/**
 * 터미널 에코 없이 비밀번호를 안전하게 입력받습니다 (TTY raw mode + 파이프 stdin 지원).
 */
export function readHiddenPassword({
  prompt = "DB 비밀번호 입력 (화면에 표시되지 않음): ",
  input = process.stdin,
  output = process.stdout,
} = {}) {
  return new Promise((resolve, reject) => {
    if (!input.isTTY) {
      let data = "";
      input.setEncoding("utf8");
      input.on("data", (chunk) => {
        data += chunk;
      });
      input.on("end", () => resolve(data.replace(/[\r\n]+$/, "")));
      input.on("error", reject);
      return;
    }

    output.write(prompt);
    const wasRaw = input.isRaw;
    input.setRawMode(true);
    input.resume();
    input.setEncoding("utf8");

    let value = "";
    const onData = (ch) => {
      if (ch === "\r" || ch === "\n") {
        cleanup();
        output.write("\n");
        resolve(value);
      } else if (ch === "\u0003") {
        cleanup();
        output.write("\n");
        reject(new Error("사용자가 입력을 취소했습니다."));
      } else if (ch === "\u007f" || ch === "\b") {
        if (value.length > 0) value = value.slice(0, -1);
      } else {
        value += ch;
      }
    };

    const cleanup = () => {
      input.removeListener("data", onData);
      if (input.isTTY) input.setRawMode(Boolean(wasRaw));
      input.pause();
    };

    input.on("data", onData);
  });
}

/**
 * `kordb secret <set|list|rm|check>` 명령 처리기
 * 셸 히스토리 노출을 막기 위해 CLI 인자로 평문 비밀번호를 직접 받는 것을 차단합니다.
 */
export async function runSecretCommand(
  args,
  {
    vaultPath = path.resolve(".kordb/vault.json"),
    masterKey = process.env.KORDB_MASTER_KEY,
    auditLogger = null,
    passwordReader = readHiddenPassword,
  } = {}
) {
  const vault = new SecretVault(vaultPath, masterKey);
  const [sub, ...rest] = args;

  if (sub === "set") {
    let name = null;
    let user = null;
    const extraPositional = [];

    for (let i = 0; i < rest.length; i++) {
      const token = rest[i];
      if (token === "--user" && rest[i + 1]) {
        user = rest[++i];
      } else if (token === "--stdin") {
        continue;
      } else if (!token.startsWith("-")) {
        if (!name) name = token;
        else extraPositional.push(token);
      }
    }

    if (!name) {
      throw new Error("사용법: kordb secret set <시크릿명> [--user <DB계정>]");
    }
    if (extraPositional.length > 0) {
      throw new Error(
        "[SECURITY] 셸 히스토리 유출 방지를 위해 비밀번호를 명령줄 인자로 직접 전달할 수 없습니다. 프롬프트 또는 --stdin 파이프를 사용하세요."
      );
    }

    const password = await passwordReader({
      prompt: `'${name}' 비밀번호 입력 (화면에 표시되지 않음): `,
    });
    if (!password) {
      throw new Error("비밀번호가 비어 있어 저장하지 않았습니다.");
    }

    const payload = user ? JSON.stringify({ user, password }) : password;
    vault.setSecret(name, payload);
    auditLogger?.record({
      actor: "cli_user",
      role: "admin",
      action: "SECRET_SET",
      sql: `vault://${name}`,
      status: "ALLOWED",
    });

    return {
      status: "SAVED",
      name,
      ref: `vault://${name}`,
      hasUser: Boolean(user),
      vaultPath,
    };
  }

  if (sub === "list") {
    return {
      vaultPath,
      secrets: vault.listMetadata(),
    };
  }

  if (sub === "rm" || sub === "delete") {
    const name = rest[0];
    if (!name) throw new Error("사용법: kordb secret rm <시크릿명>");
    const deleted = vault.deleteSecret(name);
    auditLogger?.record({
      actor: "cli_user",
      role: "admin",
      action: "SECRET_RM",
      sql: `vault://${name}`,
      status: deleted ? "ALLOWED" : "BLOCKED",
      reason: deleted ? null : "NOT_FOUND",
    });
    return { status: deleted ? "DELETED" : "NOT_FOUND", name };
  }

  if (sub === "check") {
    const name = rest[0];
    if (!name) throw new Error("사용법: kordb secret check <시크릿명>");
    if (!vault.hasSecret(name)) {
      return { status: "NOT_FOUND", name, valid: false };
    }
    try {
      const val = vault.getSecret(name);
      return { status: "OK", name, ref: `vault://${name}`, valid: Boolean(val) };
    } catch {
      return { status: "DECRYPT_FAILED", name, valid: false };
    }
  }

  throw new Error("사용법: kordb secret <set <name> [--user <user>]|list|rm <name>|check <name>>");
}
