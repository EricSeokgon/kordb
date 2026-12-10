import fs from "node:fs";
import path from "node:path";

/**
 * 경량 내장 YAML 파서 (외부 yaml 패키지 미설치 시에도 kordb.catalog.yaml / kordb.policy.yaml 로드)
 */
function parseScalar(raw) {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null" || s === "~") return null;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(",").map((item) => parseScalar(item));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const part of inner.split(",")) {
      const idx = part.indexOf(":");
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      obj[k] = parseScalar(v);
    }
    return obj;
  }
  return s;
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble && (i === 0 || line[i - 1] === " ")) {
      return line.slice(0, i);
    }
  }
  return line;
}

export function parseSimpleYaml(text) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const root = {};
  const stack = [{ indent: -1, container: root }];

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const cleanLine = stripInlineComment(rawLine);
    if (!cleanLine.trim()) continue;

    const indent = cleanLine.search(/\S/);
    const trimmed = cleanLine.trim();

    while (stack.length > 1 && stack[stack.length - 1].indent >= indent) {
      stack.pop();
    }
    const parent = stack[stack.length - 1].container;

    if (trimmed.startsWith("- ")) {
      const valStr = trimmed.slice(2).trim();
      if (!Array.isArray(parent)) {
        throw new Error(`YAML 배열 문법 오류 (line ${i + 1}): ${trimmed}`);
      }
      parent.push(parseScalar(valStr));
      continue;
    }

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) continue;

    const key = trimmed.slice(0, colonIdx).trim().replace(/^["']|["']$/g, "");
    const rest = trimmed.slice(colonIdx + 1).trim();

    if (rest === "|") {
      const blockLines = [];
      let blockIndent = null;
      while (i + 1 < lines.length) {
        const nextRaw = lines[i + 1];
        if (!nextRaw.trim()) {
          blockLines.push("");
          i++;
          continue;
        }
        const nextIndent = nextRaw.search(/\S/);
        if (nextIndent <= indent) break;
        if (blockIndent === null) blockIndent = nextIndent;
        blockLines.push(nextRaw.slice(blockIndent));
        i++;
      }
      parent[key] = blockLines.join("\n").trim();
      continue;
    }

    if (rest === "") {
      let isArray = false;
      for (let j = i + 1; j < lines.length; j++) {
        const peek = stripInlineComment(lines[j]).trim();
        if (!peek) continue;
        isArray = peek.startsWith("- ");
        break;
      }
      const child = isArray ? [] : {};
      parent[key] = child;
      stack.push({ indent, container: child });
    } else {
      parent[key] = parseScalar(rest);
    }
  }
  return root;
}

export async function loadYamlFile(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  try {
    const yamlPkg = await import("yaml");
    return yamlPkg.parse(raw);
  } catch {
    return parseSimpleYaml(raw);
  }
}

/**
 * 제로트러스트 카탈로그 검증: DB 소스 및 SSH 터널의 평문 비밀번호/개인키 저장 원천 차단
 */
export function validateCatalogSecurity(catalog) {
  const sources = catalog?.sources || {};
  for (const [name, src] of Object.entries(sources)) {
    if ("password" in src || "secret" in src || "api_key" in src) {
      throw new Error(
        `[SECURITY] 소스 '${name}'에 평문 자격증명 필드가 감지되었습니다. credential_ref('vault://' 또는 'env://')를 사용하세요.`
      );
    }
    if (src.credential_ref && !/^(vault|keychain|env):\/\//.test(src.credential_ref)) {
      throw new Error(
        `[SECURITY] 소스 '${name}'의 credential_ref 형식이 올바르지 않습니다: ${src.credential_ref}`
      );
    }
    if (src.ssh_tunnel && typeof src.ssh_tunnel === "object") {
      if ("password" in src.ssh_tunnel || "passphrase" in src.ssh_tunnel || "private_key" in src.ssh_tunnel) {
        throw new Error(
          `[SECURITY] 소스 '${name}'의 ssh_tunnel에 평문 비밀번호/개인키를 저장할 수 없습니다. private_key_path 또는 ssh-agent를 사용하세요.`
        );
      }
    }
  }
  return catalog;
}

export async function loadKorDbConfigs({
  catalogPath = "kordb.catalog.yaml",
  policyPath = "kordb.policy.yaml",
} = {}) {
  const catalog = validateCatalogSecurity(await loadYamlFile(catalogPath));
  const policy = await loadYamlFile(policyPath);
  return { catalog, policy };
}

/**
 * 런타임 자동 설정 로더
 * - 작업 디렉토리(또는 KORDB_CATALOG / KORDB_POLICY 환경변수)의 YAML이 존재하면 자동 로드 및 제로트러스트 보안 검증
 * - 파일이 없으면 내장 기본값(DEFAULT_CATALOG / DEFAULT_POLICY)으로 안전하게 폴백
 */
export async function resolveRuntimeConfigs({
  baseDir = process.cwd(),
  catalogPath = process.env.KORDB_CATALOG || null,
  policyPath = process.env.KORDB_POLICY || null,
  defaultCatalog,
  defaultPolicy,
} = {}) {
  const resolvedCatalogPath = catalogPath
    ? path.resolve(baseDir, catalogPath)
    : path.join(baseDir, "kordb.catalog.yaml");
  const resolvedPolicyPath = policyPath
    ? path.resolve(baseDir, policyPath)
    : path.join(baseDir, "kordb.policy.yaml");

  let catalog = defaultCatalog;
  let catalogSource = "default";
  if (fs.existsSync(resolvedCatalogPath)) {
    const parsed = validateCatalogSecurity(await loadYamlFile(resolvedCatalogPath));
    catalog = {
      ...defaultCatalog,
      ...parsed,
      virtual_views: parsed?.virtual_views && Object.keys(parsed.virtual_views).length > 0
        ? parsed.virtual_views
        : defaultCatalog?.virtual_views,
    };
    catalogSource = resolvedCatalogPath;
  }

  let policy = defaultPolicy;
  let policySource = "default";
  if (fs.existsSync(resolvedPolicyPath)) {
    const parsed = await loadYamlFile(resolvedPolicyPath);
    policy = {
      ...defaultPolicy,
      ...parsed,
      roles: parsed?.roles && Object.keys(parsed.roles).length > 0
        ? parsed.roles
        : defaultPolicy?.roles,
      privacy: parsed?.privacy || defaultPolicy?.privacy,
    };
    policySource = resolvedPolicyPath;
  }

  return {
    catalog,
    policy,
    loadedFrom: { catalog: catalogSource, policy: policySource },
  };
}
