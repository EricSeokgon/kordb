import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ALGO = "aes-256-gcm";

/**
 * AES-256-GCM 기반 로컬 암호화 자격증명 볼트
 * 평문 DB 비밀번호를 설정 파일에 저장하지 않고 암호화 보관합니다.
 */
export class SecretVault {
  constructor(vaultPath, masterPassword) {
    this.vaultPath = vaultPath;
    this.masterPassword = masterPassword || process.env.KORDB_MASTER_KEY || "kordb-local-dev-key";
  }

  _deriveKey(salt) {
    return crypto.scryptSync(this.masterPassword, salt, 32);
  }

  _readStore() {
    if (!fs.existsSync(this.vaultPath)) return {};
    return JSON.parse(fs.readFileSync(this.vaultPath, "utf8"));
  }

  _writeStore(data) {
    fs.mkdirSync(path.dirname(this.vaultPath), { recursive: true });
    fs.writeFileSync(this.vaultPath, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  }

  setSecret(name, plaintext) {
    if (!name || !/^[a-zA-Z0-9._-]+$/.test(name)) {
      throw new Error(`유효하지 않은 시크릿 이름입니다: ${name}`);
    }
    if (!plaintext) {
      throw new Error("빈 비밀번호는 저장할 수 없습니다.");
    }
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = this._deriveKey(salt);
    const cipher = crypto.createCipheriv(ALGO, key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    const store = this._readStore();
    store[name] = {
      salt: salt.toString("hex"),
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      ciphertext: encrypted.toString("hex"),
      updatedAt: new Date().toISOString(),
    };
    this._writeStore(store);
  }

  getSecret(name) {
    const store = this._readStore();
    const entry = store[name];
    if (!entry) return null;

    const key = this._deriveKey(Buffer.from(entry.salt, "hex"));
    const decipher = crypto.createDecipheriv(ALGO, key, Buffer.from(entry.iv, "hex"));
    decipher.setAuthTag(Buffer.from(entry.tag, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertext, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf8");
  }

  hasSecret(name) {
    const store = this._readStore();
    return Boolean(store[name]);
  }

  deleteSecret(name) {
    const store = this._readStore();
    if (!store[name]) return false;
    delete store[name];
    this._writeStore(store);
    return true;
  }

  listSecretNames() {
    return Object.keys(this._readStore());
  }

  listMetadata() {
    const store = this._readStore();
    return Object.entries(store).map(([name, entry]) => ({
      name,
      ref: `vault://${name}`,
      updatedAt: entry.updatedAt,
    }));
  }
}
