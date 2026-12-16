/**
 * Which `profiles` columns hold secret material, and the `secret_ref` bookkeeping that lets `state.db` keep only
 * a reference to the OS credential store.
 *
 * `profiles.json` shape (all optional, stored in `profiles.secret_refs_json`):
 *
 * ```json
 * {
 *   "auth.accessToken": "aac3/<data-dir-digest>/<profileId>/auth.accessToken",
 *   "binding.e2ePrivateKey": "aac3/<data-dir-digest>/<profileId>/binding.e2ePrivateKey"
 * }
 * ```
 *
 * An entry means "this field lives in the credential store under that reference, and the JSON column must not
 * carry it". The reference is stored (not derived on the fly) so a moved/renamed data directory keeps working,
 * and so a future backend can namespace differently without a migration.
 */

import { createHash } from "node:crypto";
import path from "node:path";

/** Fields whose values must never be written to `state.db` in plaintext. */
export const PROFILE_SECRET_FIELDS = {
  accessToken: "auth.accessToken",
  refreshToken: "auth.refreshToken",
  deviceSecret: "binding.deviceSecret",
  e2ePrivateKey: "binding.e2ePrivateKey",
} as const;

export type ProfileSecretField = (typeof PROFILE_SECRET_FIELDS)[keyof typeof PROFILE_SECRET_FIELDS];

/** field -> credential-store reference. */
export type ProfileSecretRefs = Record<string, string>;

/** Prefix for account names. `aac3` = Agents Anywhere Connector v3. */
const REF_ROOT = "aac3";

/**
 * Stable account namespace for one data directory.
 *
 * The data directory is hashed rather than embedded: keychain account names can leak into `security` dumps and
 * logs, and two Connectors (a temp data dir, a second install) must not overwrite each other's credentials.
 */
export function profileSecretPrefix(dataDir: string): string {
  const digest = createHash("sha256").update(path.resolve(dataDir), "utf8").digest("hex").slice(0, 16);
  return `${REF_ROOT}/${digest}`;
}

export function buildProfileSecretRef(prefix: string, profileId: string, field: ProfileSecretField): string {
  return `${prefix}/${profileId}/${field}`;
}

/** Parses `secret_refs_json`, ignoring anything that is not a `string -> string` map. */
export function parseProfileSecretRefs(raw: unknown): ProfileSecretRefs {
  if (typeof raw !== "string" || raw.length === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return {};
  const refs: ProfileSecretRefs = {};
  for (const [field, ref] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof ref === "string" && ref.length > 0) refs[field] = ref;
  }
  return refs;
}

/**
 * Canonical serialization (sorted keys) so re-reading a row produces byte-identical JSON and the hydration code
 * can decide "nothing changed" by string comparison instead of rewriting the row — and re-running `VACUUM` — on
 * every read.
 */
export function stringifyProfileSecretRefs(refs: ProfileSecretRefs): string | null {
  const fields = Object.keys(refs).sort();
  if (fields.length === 0) return null;
  const ordered: ProfileSecretRefs = {};
  for (const field of fields) ordered[field] = refs[field]!;
  return JSON.stringify(ordered);
}

function cloneKeepingSecrets(
  value: Record<string, unknown>,
  presentFields: ProfileSecretField[],
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...value };
  for (const field of presentFields) {
    const key = field.slice(field.indexOf(".") + 1);
    delete out[key];
  }
  return out;
}

/**
 * Returns the JSON-safe auth object: a field is dropped only when the credential store owns it, so the fallback
 * path (no store, or a failed write) still writes the value inline exactly like the old code did.
 */
export function stripProfileAuthSecrets(
  auth: Record<string, unknown>,
  refs: ProfileSecretRefs,
): Record<string, unknown> {
  const owned: ProfileSecretField[] = [];
  if (refs[PROFILE_SECRET_FIELDS.accessToken]) owned.push(PROFILE_SECRET_FIELDS.accessToken);
  if (refs[PROFILE_SECRET_FIELDS.refreshToken]) owned.push(PROFILE_SECRET_FIELDS.refreshToken);
  const out = cloneKeepingSecrets(auth, owned);
  if (typeof out.refreshToken === "string" && out.refreshToken.length === 0) delete out.refreshToken;
  return out;
}

/** Binding counterpart of {@link stripProfileAuthSecrets}; `e2ePublicKey` stays in the database on purpose. */
export function stripProfileBindingSecrets(
  binding: Record<string, unknown>,
  refs: ProfileSecretRefs,
): Record<string, unknown> {
  const owned: ProfileSecretField[] = [];
  if (refs[PROFILE_SECRET_FIELDS.deviceSecret]) owned.push(PROFILE_SECRET_FIELDS.deviceSecret);
  if (refs[PROFILE_SECRET_FIELDS.e2ePrivateKey]) owned.push(PROFILE_SECRET_FIELDS.e2ePrivateKey);
  const out = cloneKeepingSecrets(binding, owned);
  if (typeof out.deviceSecret === "string" && out.deviceSecret.length === 0) delete out.deviceSecret;
  return out;
}

function parseObject(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function hasNonEmptyString(obj: Record<string, unknown>, key: string): boolean {
  return typeof obj[key] === "string" && (obj[key] as string).length > 0;
}

/**
 * True when a `profiles` row still carries secret material inline — i.e. a pre-M19 row, or a row whose
 * credential-store write failed. Used to decide whether the database file must be compacted after the plaintext
 * is replaced (`VACUUM` is the only way to drop the old bytes from the file).
 */
export function profileRowHasPlaintextSecrets(row: {
  auth_json?: unknown;
  binding_json?: unknown;
}): boolean {
  const auth = parseObject(row.auth_json);
  if (auth && (hasNonEmptyString(auth, "accessToken") || hasNonEmptyString(auth, "refreshToken"))) return true;
  const binding = parseObject(row.binding_json);
  if (binding && (hasNonEmptyString(binding, "deviceSecret") || hasNonEmptyString(binding, "e2ePrivateKey"))) {
    return true;
  }
  return false;
}
