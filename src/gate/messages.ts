import { join, resolve as resolvePath } from "node:path";
import { DIALOG_LINE_LIMIT } from "../core/limits.ts";
import type { Exec } from "../platform/exec.ts";
import type { RememberKind, TrustDuration } from "../policy/trust.ts";
import type { GenerateSource, Operation, SourceSpec } from "../policy/types.ts";
import { PASSWORD_DEFAULT_LENGTH, RSA_DEFAULT_BITS, dependenciesOf } from "../policy/validate.ts";

/**
 * Every word zks shows in an approval dialog, in English and Spanish.
 * The Spanish copy is neutral (understandable in any Spanish-speaking country) and impersonal.
 * Rules for all copy: say what will happen, where, with which secret NAME (never a value), what is
 * risky and what each button does; no jargon (no "target key", "anchor", "HMAC", "sink"...).
 */
export type Lang = "en" | "es";

export interface Dialog {
  title: string;
  lines: string[];
}

export interface Buttons {
  deny: string;
  approve: string;
  approveOnce: string;
  remember: string;
  cancel: string;
  save: string;
}

/** One write of an apply or rotate, as the dialog lists it. */
export interface WriteLine {
  name: string;
  secret: boolean;
  destination: string;
  source: string;
  /** What no remembered approval covers: the place itself, or this value at a remembered place; null when covered. */
  isNew: "place" | "value" | null;
}

export interface RunDialogInput {
  project: string;
  command: string;
  args: string;
  dir: string;
  variables: Array<{ name: string; secret: boolean; source: string }>;
  /** False when the command always asks (Deny / Approve only): it reads the clipboard or names a file zks cannot read. */
  rememberable: boolean;
}

export interface DeployDialogInput {
  project: string;
  projectId: string;
  teamId: string;
  commit: string;
  /** First line of the commit message, already shortened and printable. */
  subject: string;
  branch: string;
  domain: string;
  dir: string;
  variables: Array<{ name: string; secret: boolean; source: string }>;
  commitVariable?: string;
  healthUrl?: string;
  /** The version that is live now; null when nothing was ever published. */
  previous: string | null;
}

export interface ImportDialogInput {
  count: number;
  projects: string;
  actors: string;
  from: string;
  to: string;
  actions: string;
  approvals: string;
}

export interface RestoreDialogInput {
  /** Record number where the backup departs from the local log; null when there is no divergence. */
  divergenceAt: { record: number; lost: number; total: number } | null;
  /** The local log could not be compared with the backup. */
  compareFailed: boolean;
  backupOlder: boolean;
  backupRecords: number;
  currentRecords: number;
  /** Trusted places of the backup, already shortened and sanitized. */
  places: string[];
  morePlaces: number;
  placesCount: number;
}

export interface LoginDialogInput {
  origin: string;
  url: string;
  user: string;
  item: string;
  /** Keychain item that makes the verification code, when the login has one. */
  codeItem?: string;
  from: string;
  changed: boolean;
  /** Isolated browser profile id, or the browser window the page lives in. */
  browser: { isolated: true; profile: string } | { isolated: false; space: string; page: string };
  /** False when the login always asks (Deny / Approve only): zks cannot tell whether a password changed. */
  rememberable: boolean;
  /** The logins "Remember..." covers besides this one; they do not start now. */
  others: Array<{ name: string; url: string; user: string; item: string; codeItem?: string; from: string; changed: boolean }>;
}

export type ConfigChange =
  | { kind: "set-capture-profile"; value: string }
  | { kind: "set-sheets-webhook"; value: string }
  | { kind: "unset-capture-profile" }
  | { kind: "unset-sheets-webhook" };

export interface Messages {
  buttons: Buttons;
  /** The list "Remember..." opens: for how long the new values, the command or the logins stop asking. */
  remember: { prompts: Record<RememberKind, string>; choices: Record<TrustDuration | "always", string> };
  /** Words for a place or a source inside a line. */
  andMore(n: number): string;
  destination(op: Operation): string;
  source(source: SourceSpec | undefined, cwd: string): string;
  /** apply / rotate. `rotate` adds the rotation header; every dialog lists every write. */
  writes(input: {
    project: string;
    writes: WriteLine[];
    rotate?: { name: string; rebuilt: string[] };
    clipboard: string[];
    /** One write per distinct place of a write marked NEW; the "Remember..." note names each place. */
    newPlaces: Operation[];
  }): Dialog;
  run(input: RunDialogInput): Dialog;
  deploy(input: DeployDialogInput): Dialog;
  revokeDatabaseCredentials(input: { name: string; engine: string; database: string; host: string }): Dialog;
  promptValue(name: string): Dialog;
  promptToken(account: string): Dialog;
  deleteToken(account: string): Dialog;
  /** `zks vault unprotect`: the items any program could read afterwards. */
  unprotect(items: string[]): Dialog;
  importAudit(input: ImportDialogInput): Dialog;
  restoreAudit(input: RestoreDialogInput): Dialog;
  configChange(change: ConfigChange): Dialog;
  replaceFromClipboard(store: string): Dialog;
  storeClipboard(store: string): Dialog;
  replaceFromFile(store: string, file: string, bytes: number): Dialog;
  storeFile(store: string, file: string, bytes: number): Dialog;
  fillStored(input: { store: string; origin: string; from: string; changed: boolean }): Dialog;
  replaceFromBrowser(input: { store: string; mode: "read" | "generate"; where: WhereInput }): Dialog;
  login(input: LoginDialogInput): Dialog;
}

export type WhereInput =
  | { isolated: true; origin: string | null; profile: string }
  | { isolated: false; origin: string | null; space: string; page: string };

/** What the audit log records as the place of an item that was never captured: shown as "an unknown place". */
export const UNKNOWN_PLACE = "unknown";
const placeOf = (lang: Lang, from: string): string =>
  from === UNKNOWN_PLACE ? (lang === "es" ? "un lugar desconocido" : "an unknown place") : from;

const one = (n: number, singular: string, plural: string): string => `${n} ${n === 1 ? singular : plural}`;

/** arn:aws:iam::123456789012:role/path/zks-deploy -> zks-deploy@123456789012 (anything else is shown whole). */
function shortRole(arn: string): string {
  const m = /^arn:aws[a-z-]*:iam::(\d{12}):role\/(?:.*\/)?([^/]+)$/.exec(arn);
  return m ? `${m[2]}@${m[1]}` : arn;
}

/**
 * A KMS key is shown whole: only the constant "arn:aws:kms:" prefix is dropped (region, account and key
 * or alias name stay, because an alias name is chosen by whoever creates it). A bare key id or alias is shown as is.
 */
const shortKey = (id: string): string => id.replace(/^arn:aws[a-z-]*:kms:/, "");

function generateText(lang: Lang, source: GenerateSource): string {
  const en = lang === "en";
  switch (source.format ?? "random") {
    case "random":
      return en ? `a NEW random value (${source.bytes ?? 32} bytes)` : `un valor aleatorio NUEVO (${source.bytes ?? 32} bytes)`;
    case "password":
      return en
        ? `a NEW password (${source.length ?? PASSWORD_DEFAULT_LENGTH} characters)`
        : `una contraseña NUEVA (${source.length ?? PASSWORD_DEFAULT_LENGTH} caracteres)`;
    case "rsa-private-key":
      return en ? `a NEW RSA private key (${source.bits ?? RSA_DEFAULT_BITS} bits)` : `una clave privada RSA NUEVA (${source.bits ?? RSA_DEFAULT_BITS} bits)`;
    case "uuid":
      return en ? "a NEW UUID" : "un UUID NUEVO";
    case "jwt-secret":
      return en ? "a NEW JWT signing key" : "una clave NUEVA para firmar JWT";
    case "ed25519-private-key":
      return en ? "a NEW Ed25519 private key" : "una clave privada Ed25519 NUEVA";
  }
}

/** Where the value comes from, short enough to follow "value: " on a write line. */
function sourceText(lang: Lang, source: SourceSpec | undefined, cwd: string): string {
  const en = lang === "en";
  if (!source) return en ? "a fixed value from the policy file" : "un valor fijo del archivo de política";
  switch (source.kind) {
    case "op":
      return en ? `from 1Password ${source.ref}` : `de 1Password ${source.ref}`;
    case "keychain":
      return en ? `from the Keychain ${source.service}/${source.account}` : `del Llavero ${source.service}/${source.account}`;
    case "prompt":
      return en ? "typed by you in a hidden box" : "escrito por usted en un cuadro oculto";
    case "clipboard":
      return en ? "from the clipboard (cleared afterwards)" : "del portapapeles (se borra después)";
    case "generate":
      return generateText(lang, source);
    case "dotenv": {
      const file = resolvePath(cwd, source.path);
      const entry = source.key ? ` (${en ? "entry" : "entrada"} ${source.key})` : "";
      return en ? `from the file ${file}${entry}` : `del archivo ${file}${entry}`;
    }
    case "db-credential": {
      const engine = source.engine ?? "postgres";
      const db = `${engine} ${source.database}@${source.host}${source.port ? `:${source.port}` : ""}`;
      const ttl = source.ttl ?? "1h";
      const grants = source.grants ?? "read";
      const tls = source.tls ?? "require";
      return en
        ? `a NEW temporary database login (${db}, admin ${source.username}, ${ttl}, ${grants}, encryption ${tls})`
        : `un acceso temporal NUEVO a la base de datos (${db}, admin ${source.username}, ${ttl}, ${grants}, cifrado ${tls})`;
    }
    case "public-key":
      return en ? `the public key of ${source.of}` : `la clave pública de ${source.of}`;
    case "template":
      return en ? `built from ${dependenciesOf(source).join(", ")}` : `armado con ${dependenciesOf(source).join(", ")}`;
  }
}

const parts = (...items: Array<string | false | undefined>): string => items.filter((i): i is string => typeof i === "string" && i !== "").join(", ");

/** The place, with every identifier the human needs to recognise it, as short as possible. */
function destinationText(lang: Lang, op: Operation): string {
  const en = lang === "en";
  const target = op.target;
  switch (target.provider) {
    case "vercel": {
      const detail = parts(
        target.teamId && (en ? `team ${target.teamId}` : `equipo ${target.teamId}`),
        target.environments.join(" + "),
        target.gitBranch && (en ? `branch ${target.gitBranch}` : `rama ${target.gitBranch}`),
      );
      return en ? `Vercel project ${target.projectId} (${detail})` : `Vercel, proyecto ${target.projectId} (${detail})`;
    }
    case "aws-ssm":
    case "aws-sm": {
      const service = target.provider === "aws-ssm" ? "AWS SSM" : "AWS Secrets Manager";
      const detail = parts(
        target.region,
        target.roleArn && (en ? `role ${shortRole(target.roleArn)}` : `rol ${shortRole(target.roleArn)}`),
        target.profile && (en ? `profile ${target.profile}` : `perfil ${target.profile}`),
        target.kmsKeyId && (en ? `key ${shortKey(target.kmsKeyId)}` : `clave ${shortKey(target.kmsKeyId)}`),
      );
      return `${service} ${target.prefix}${op.name} (${detail})`;
    }
    case "github": {
      const kind = op.variable.sensitive ? (en ? "secret" : "secreto") : "variable";
      const env = target.environment ? ` (${en ? "environment" : "entorno"} ${target.environment})` : "";
      return `GitHub ${target.repo}${env}, ${en ? "as" : "como"} ${kind}`;
    }
    case "railway": {
      const detail = parts(
        en ? `environment ${target.environmentId}` : `entorno ${target.environmentId}`,
        target.serviceId && (en ? `service ${target.serviceId}` : `servicio ${target.serviceId}`),
      );
      return en ? `Railway project ${target.projectId} (${detail})` : `Railway, proyecto ${target.projectId} (${detail})`;
    }
    case "supabase":
      return en ? `Supabase project ${target.projectRef}` : `Supabase, proyecto ${target.projectRef}`;
    case "netlify": {
      const detail = parts(target.siteId && (en ? `site ${target.siteId}` : `sitio ${target.siteId}`), en ? `context ${target.context}` : `contexto ${target.context}`);
      return en ? `Netlify account ${target.accountId} (${detail})` : `Netlify, cuenta ${target.accountId} (${detail})`;
    }
    case "docker-swarm":
      return en
        ? `Docker Swarm secret ${op.name} at ${target.host}${target.replace === true ? " (replaces an existing one)" : ""}`
        : `Docker Swarm, secreto ${op.name} en ${target.host}${target.replace === true ? " (reemplaza uno existente)" : ""}`;
    case "compose":
      return en ? `Compose secret file ${join(target.dir, op.name)} (plain text)` : `archivo de secreto de Compose ${join(target.dir, op.name)} (texto sin cifrar)`;
    case "dotenv":
      return en ? `file ${target.path} (plain text .env)` : `archivo ${target.path} (.env en texto sin cifrar)`;
    case "cpanel":
      return en
        ? `cPanel file ${target.path} on ${target.origin} (account ${target.user})`
        : `cPanel, archivo ${target.path} en ${target.origin} (cuenta ${target.user})`;
  }
}

/** The place where "Remember..." trusts the approved values of `op` (the same scope as its trust key, see policy/trust.ts). */
function scopeText(lang: Lang, op: Operation): string {
  const en = lang === "en";
  const target = op.target;
  switch (target.provider) {
    case "vercel":
      if (target.teamId === undefined) return en ? "your personal Vercel account (all its projects)" : "su cuenta personal de Vercel (todos sus proyectos)";
      return en ? `Vercel team ${target.teamId} (all its projects)` : `el equipo ${target.teamId} de Vercel (todos sus proyectos)`;
    case "github": {
      const owner = (target.repo.split("/")[0] as string).toLowerCase();
      return en ? `GitHub owner ${owner} (all its repositories)` : `el dueño ${owner} de GitHub (todos sus repositorios)`;
    }
    case "aws-ssm":
    case "aws-sm": {
      const profile = target.profile ?? "default";
      const role = target.roleArn ? shortRole(target.roleArn) : "";
      return en
        ? `AWS profile ${profile}, ${role ? `role ${role}` : "no role"}, region ${target.region} (any name)`
        : `AWS perfil ${profile}, ${role ? `rol ${role}` : "sin rol"}, región ${target.region} (cualquier nombre)`;
    }
    case "railway":
      return en ? `Railway project ${target.projectId}` : `el proyecto ${target.projectId} de Railway`;
    case "supabase":
      return en ? `Supabase project ${target.projectRef}` : `el proyecto ${target.projectRef} de Supabase`;
    case "netlify":
      return en ? `Netlify account ${target.accountId} (all its sites)` : `la cuenta ${target.accountId} de Netlify (todos sus sitios)`;
    case "docker-swarm":
      return en ? `Docker Swarm at ${target.host}` : `Docker Swarm en ${target.host}`;
    case "compose":
      return en ? `the folder ${target.dir}` : `la carpeta ${target.dir}`;
    case "dotenv":
      return en ? `the file ${target.path}` : `el archivo ${target.path}`;
    case "cpanel":
      return en
        ? `the cPanel file ${target.path} on ${target.origin} (account ${target.user})`
        : `el archivo cPanel ${target.path} en ${target.origin} (cuenta ${target.user})`;
  }
}

/** The kind of thing "Remember..." trusts for the place of `op`, without its name. */
function kindText(lang: Lang, op: Operation): string {
  const en = lang === "en";
  const target = op.target;
  switch (target.provider) {
    case "vercel":
      return target.teamId === undefined ? (en ? "personal Vercel account" : "cuenta personal de Vercel") : en ? "Vercel team" : "equipo de Vercel";
    case "github":
      return en ? "GitHub owner" : "dueño de GitHub";
    case "aws-ssm":
    case "aws-sm":
      return en ? "AWS profile + role + region" : "AWS perfil + rol + región";
    case "railway":
      return en ? "Railway project" : "proyecto de Railway";
    case "supabase":
      return en ? "Supabase project" : "proyecto de Supabase";
    case "netlify":
      return en ? "Netlify account" : "cuenta de Netlify";
    case "docker-swarm":
      return en ? "Docker Swarm host" : "host de Docker Swarm";
    case "compose":
      return en ? "Compose folder" : "carpeta de Compose";
    case "dotenv":
      return en ? ".env file" : "archivo .env";
    case "cpanel":
      return en ? "cPanel file" : "archivo cPanel";
  }
}

/** The two lines under the writes that explain "Remember...": the places it covers, and what still asks. */
function alwaysNote(lang: Lang, buttons: Buttons, places: Operation[]): [covers: string, asks: string] {
  const en = lang === "en";
  const head = en
    ? `"${buttons.remember}" saves now and stops asking, for a time you choose, in every project, for the values marked NEW, at: `
    : `"${buttons.remember}" guarda y deja de preguntar, por un tiempo, en todo proyecto, por los valores marcados NUEVO, en: `;
  const tail = en
    ? "Another value, or another source for the same name, asks again. Rotations and clipboard reads still ask. Undo: zks trust list, then zks trust remove <key>."
    : "Otro valor, u otra fuente del mismo nombre, vuelve a preguntar. Las rotaciones y las lecturas del portapapeles siguen preguntando. Deshacer: zks trust list y zks trust remove <clave>.";
  const scopes = [...new Set(places.map((op) => scopeText(lang, op)))].join("; ");
  // Too many places to name each one: say which kind of place each line marked NEW has.
  const kinds = [...new Set(places.map((op) => kindText(lang, op)))].join(", ");
  const generic = en ? `the whole place of each of those lines (${kinds})` : `el lugar completo de cada una de esas líneas (${kinds})`;
  const bare = en ? "the whole place of each of those lines" : "el lugar completo de cada una de esas líneas";
  const room = DIALOG_LINE_LIMIT - head.length - 1;
  return [`${head}${[scopes, generic, bare].find((text) => text.length <= room)!}.`, tail];
}

/** The lines of an apply or rotate dialog: header, one line per write, a blank line and the notes. */
function writesLines(lang: Lang, buttons: Buttons, input: Parameters<Messages["writes"]>[0]): string[] {
  const en = lang === "en";
  const { project, writes, rotate, clipboard, newPlaces } = input;
  let header: string[];
  if (rotate) {
    const rebuilt = rotate.rebuilt.join(", ");
    header = en
      ? [
          `zks wants to rotate ${rotate.name} in project "${project}": a NEW value replaces the current one in ${one(writes.length, "place", "places")}.` +
            (rebuilt ? ` Values built from it (${rebuilt}) are rebuilt with the new value.` : ""),
          "The old value is NOT cancelled at the services: if it leaked, cancel it there too.",
        ]
      : [
          `zks quiere rotar ${rotate.name} en el proyecto "${project}": un valor NUEVO reemplaza al actual en ${one(writes.length, "lugar", "lugares")}.` +
            (rebuilt ? ` Los valores armados con él (${rebuilt}) se rehacen con el valor nuevo.` : ""),
          "El valor anterior NO se anula en los servicios: si se filtró, también hay que anularlo allí.",
        ];
  } else {
    header = [
      en
        ? `zks wants to save ${one(writes.length, "value", "values")} for project "${project}". Values are never shown here. Approve only if you asked for this.`
        : `zks quiere guardar ${one(writes.length, "valor", "valores")} del proyecto "${project}". Aquí nunca se muestran los valores. Aprobar solo si fue usted quien lo pidió.`,
    ];
  }
  const lines = [...header];
  const marks = en ? { place: " [NEW place]", value: " [NEW value for this place]" } : { place: " [LUGAR NUEVO]", value: " [VALOR NUEVO para este lugar]" };
  for (const w of writes) {
    lines.push(
      en
        ? `- ${w.name} (${w.secret ? "secret" : "not secret"}) -> ${w.destination}; value: ${w.source}${w.isNew ? marks[w.isNew] : ""}`
        : `- ${w.name} (${w.secret ? "secreto" : "no secreto"}) -> ${w.destination}; valor: ${w.source}${w.isNew ? marks[w.isNew] : ""}`,
    );
  }
  const footer: string[] = [];
  if (clipboard.length > 0) footer.push(en ? `This reads the clipboard: ${clipboard.join(", ")}.` : `Esto lee el portapapeles: ${clipboard.join(", ")}.`);
  if (newPlaces.length > 0) footer.push(...alwaysNote(lang, buttons, newPlaces));
  return footer.length > 0 ? [...lines, "", ...footer] : lines;
}

const EN: Messages = {
  buttons: {
    deny: "Deny",
    approve: "Approve",
    approveOnce: "Approve this time",
    remember: "Remember...",
    cancel: "Cancel",
    save: "Save",
  },
  remember: {
    prompts: {
      places: "Stop asking for the values marked NEW, at those places, for how long? Another value, a rotation or a clipboard read still asks.",
      command: "Stop asking for this exact command for how long? If its arguments, its values or any file of its project folder change, it asks again, also when the command itself changes one.",
      login: "Stop asking for the logins this dialog lists for how long? If a page, a user name, a form or a saved password changes, it asks again.",
    },
    choices: { "15m": "15 minutes", "1h": "1 hour", "8h": "8 hours", always: "Always" },
  },
  andMore: (n) => `and ${n} more`,
  destination: (op) => destinationText("en", op),
  source: (source, cwd) => sourceText("en", source, cwd),
  writes: (input) => ({
    title: input.rotate ? "zks: approve a secret rotation" : "zks: approve saving secrets",
    lines: writesLines("en", EN.buttons, input),
  }),
  run({ project, command, args, dir, variables, rememberable }) {
    return {
      title: "zks: approve running a command with secrets",
      lines: [
        `zks wants to run a command with ${one(variables.length, "value", "values")} from project "${project}".`,
        `Command: ${command}`,
        "Arguments:",
        args,
        `Folder: ${dir}`,
        "Values it will receive:",
        ...variables.map((v) => `- ${v.name} (${v.secret ? "secret" : "not secret"}); value: ${v.source}`),
        "",
        `Risk: the command, and every program it starts, can read these values. ${rememberable ? `"${EN.buttons.remember}" stops asking, for the time you choose, only while the command, its values and every file of its project folder stay the same. Files it uses from other folders can change without asking.` : "zks asks every time."} Approve only if you recognize the command; otherwise choose "${EN.buttons.deny}".`,
      ],
    };
  },
  deploy(i) {
    return {
      title: "zks: approve publishing to production",
      lines: [
        `zks wants to build project "${i.project}" and publish it at ${i.domain}, in production on Vercel (project ${i.projectId}, team ${i.teamId}).`,
        `Commit: ${i.commit} (branch ${i.branch}), "${i.subject}"`,
        `Folder: ${i.dir}`,
        i.variables.length > 0 || i.commitVariable ? "Values the build will receive:" : "The build receives no values from zks.",
        ...i.variables.map((v) => `- ${v.name} (${v.secret ? "secret" : "not secret"}); value: ${v.source}`),
        ...(i.commitVariable ? [`- ${i.commitVariable} (not secret); value: the commit above`] : []),
        i.previous ? `Live now at ${i.domain}: ${i.previous}.` : "There is no previous version in production: if the new one fails, there is nothing to put back.",
        i.healthUrl
          ? `Health check after publishing: ${i.healthUrl}. ${i.previous ? `If it fails, zks puts the previous version (${i.previous}) back.` : "If it fails, the new version stays live."}`
          : "No health check: zks does not verify the site after publishing, so it puts nothing back.",
        "",
        `Risk: the build runs the code of this folder and its dependencies, which can read these values. Visitors keep the current version until the new one is uploaded and confirmed. zks asks every time. Approve only if you want to publish this commit now; otherwise choose "${EN.buttons.deny}".`,
      ],
    };
  },
  revokeDatabaseCredentials({ name, engine, database, host }) {
    return {
      title: "zks: approve removing database logins",
      lines: [
        `zks wants to delete every temporary database login it created for ${name} (${engine} database ${database} on ${host}), even the ones that have not expired.`,
        "Apps that still use one of them lose access right now.",
      ],
    };
  },
  promptValue: (name) => ({ title: "zks: type a secret", lines: [`Type the value for ${name}. It is hidden and the agent never sees it.`] }),
  promptToken: (account) => ({
    title: "zks: save a token",
    lines: [`Paste the ${account} token. It is saved in the macOS Keychain and never shown again.`],
  }),
  deleteToken: (account) => ({
    title: "zks: approve deleting a token",
    lines: [`zks wants to delete the saved ${account} token from the Keychain. Until you save it again (zks auth set ${account}), zks cannot use ${account}.`],
  }),
  unprotect: (items) => ({
    title: "zks: approve removing a protection",
    lines: [
      `zks wants to remove the protection of ${one(items.length, "secret", "secrets")} saved in the Keychain:`,
      ...items.map((item) => `- ${item}`),
      "",
      `Risk: afterwards any program on this Mac that runs with your user can read them without asking. Approve only if one of your tools needs to read them by itself; otherwise choose "${EN.buttons.deny}".`,
    ],
  }),
  importAudit(i) {
    return {
      title: "zks: approve adding audit records",
      lines: [
        `zks wants to add ${one(i.count, "record", "records")} from a file to its audit log (the list of what zks did).`,
        `Projects: ${i.projects}`,
        `Done by: ${i.actors}`,
        `Period: from ${i.from} to ${i.to}`,
        `Actions: ${i.actions}`,
        `How the file says they were approved: ${i.approvals}`,
        "The file continues the current log with no gaps and no edits.",
        `Risk: the records are added as they are. Approve only a file you trust; otherwise choose "${EN.buttons.deny}".`,
      ],
    };
  },
  restoreAudit(i) {
    return {
      title: "zks: approve restoring a backup",
      lines: [
        "zks wants to REPLACE its audit log, its list of remembered places and its tamper check with the ones in a backup.",
        // Warnings come first: the dialog cap must never be what drops them.
        ...(i.divergenceAt
          ? [
              `WARNING: the backup's history differs from this log at record ${i.divergenceAt.record}. Approving discards the local records from that point (${i.divergenceAt.lost} of ${i.divergenceAt.total}).`,
            ]
          : []),
        ...(i.compareFailed ? ["WARNING: the local log could not be compared with the backup. Approving may discard local records."] : []),
        ...(i.backupOlder ? ["WARNING: the backup is OLDER than the local log. Some records will be lost."] : []),
        `Backup: ${one(i.backupRecords, "audit record", "audit records")} and ${one(i.placesCount, "remembered place", "remembered places")}:`,
        ...i.places.map((p) => `  ${p}`),
        ...(i.morePlaces > 0 ? [`  and ${i.morePlaces} more`] : []),
        `Now: ${one(i.currentRecords, "audit record", "audit records")}.`,
        `Risk: this cannot be undone. Approve only if you chose this backup yourself; otherwise choose "${EN.buttons.deny}".`,
      ],
    };
  },
  configChange(change) {
    const title = "zks: approve a setting change";
    switch (change.kind) {
      case "set-capture-profile":
        return {
          title,
          lines: [
            `zks wants to do its website captures in the separate browser profile "${change.value}" (setting capture-profile).`,
            `Approve only if you made that profile for zks; otherwise choose "${EN.buttons.deny}".`,
          ],
        };
      case "set-sheets-webhook":
        return {
          title,
          lines: [
            `zks wants to send a copy of its audit log (names, places and times, never values) to this Google Sheets address: ${change.value}`,
            `Approve only if that address is yours; otherwise choose "${EN.buttons.deny}".`,
          ],
        };
      case "unset-capture-profile":
        return { title, lines: ["zks wants to stop using a separate browser profile for captures (setting capture-profile)."] };
      case "unset-sheets-webhook":
        return { title, lines: ["zks wants to stop sending a copy of its audit log to Google Sheets (setting sheets-webhook)."] };
    }
  },
  replaceFromClipboard: (store) => ({
    title: "zks: approve replacing a saved secret",
    lines: [
      `zks wants to REPLACE the secret saved in the Keychain as ${store} with what is on the clipboard.`,
      "The current value is overwritten. zks clears the clipboard afterwards.",
    ],
  }),
  storeClipboard: (store) => ({
    title: "zks: approve saving the clipboard",
    lines: [`zks wants to save what is on the clipboard in the Keychain as ${store}.`, "zks clears the clipboard afterwards."],
  }),
  replaceFromFile: (store, file, bytes) => ({
    title: "zks: approve replacing a saved secret",
    lines: [
      `zks wants to REPLACE the secret saved in the Keychain as ${store} with the contents of the file ${file} (${bytes} bytes).`,
      "The current value is overwritten. zks deletes the file afterwards.",
    ],
  }),
  storeFile: (store, file, bytes) => ({
    title: "zks: approve saving a file",
    lines: [`zks wants to save the contents of the file ${file} (${bytes} bytes) in the Keychain as ${store}.`, "zks deletes the file afterwards."],
  }),
  fillStored: ({ store, origin, from: raw, changed }) => {
    const from = placeOf("en", raw);
    return {
      title: "zks: approve typing a saved secret",
      lines: [
        `zks wants to type the secret saved as ${store} into the website ${origin}.`,
        changed
          ? `It was saved from ${from}, but it was changed after that. Approve only if you expect it on this website.`
          : `It was saved from ${from}. Approve only if you expect it on this website.`,
      ],
    };
  },
  replaceFromBrowser({ store, mode, where }) {
    const place =
      where.isolated
        ? `${where.origin ?? "the current page"} (separate browser profile ${where.profile})`
        : `${where.origin ?? "the current page (website not checked)"} (browser window ${where.space}, page ${where.page})`;
    return {
      title: "zks: approve replacing a saved secret",
      lines: [
        `zks wants to REPLACE the secret saved in the Keychain as ${store}.`,
        mode === "read" ? `The new value is read from ${place}.` : `The new value is a random password made by zks and typed into ${place}.`,
      ],
    };
  },
  login(i) {
    const browser = i.browser.isolated
      ? `the separate browser profile ${i.browser.profile}`
      : `browser window ${i.browser.space}, page ${i.browser.page}`;
    return {
      title: "zks: approve logging in to a website",
      lines: [
        `zks wants to log in to ${i.origin}.`,
        `Page: ${i.url}`,
        `User name: ${i.user}`,
        `Password: the one saved in the Keychain as ${i.item}. zks types it into the password box and submits the form.`,
        i.changed ? `It was saved from ${placeOf("en", i.from)}, but it was changed after that.` : `It was saved from ${placeOf("en", i.from)}.`,
        ...(i.codeItem === undefined ? [] : [`Verification code: zks makes it from the secret saved in the Keychain as ${i.codeItem} and types it.`]),
        `Browser: ${browser}. The login stays open there afterwards.`,
        ...(i.rememberable && i.others.length > 0
          ? [
              `"${EN.buttons.remember}" also covers these logins, which do not start now:`,
              ...i.others.map((o) => `- ${o.name}: user name ${o.user}, page ${o.url}, password saved as ${o.item} (from ${placeOf("en", o.from)}${o.changed ? ", but changed after that" : ""})${o.codeItem === undefined ? "" : `, verification code from ${o.codeItem}`}`),
            ]
          : []),
        i.rememberable
          ? `"${EN.buttons.remember}" stops asking, for the time you choose, while the page, the user name, the form, the saved password and the browser profile stay the same. Until then zks can log in again without asking: use it for test accounts, not for real ones.`
          : "zks asks every time.",
      ],
    };
  },
};

const ES: Messages = {
  buttons: {
    deny: "Rechazar",
    approve: "Aprobar",
    approveOnce: "Aprobar solo esta vez",
    remember: "Recordar...",
    cancel: "Cancelar",
    save: "Guardar",
  },
  remember: {
    prompts: {
      places: "¿Durante cuánto tiempo dejar de preguntar por los valores marcados NUEVO, en esos lugares? Otro valor, una rotación o una lectura del portapapeles vuelve a preguntar.",
      command: "¿Durante cuánto tiempo dejar de preguntar por este comando exacto? Si cambian sus argumentos, sus valores o cualquier archivo de la carpeta del proyecto, vuelve a preguntar, también cuando lo cambia el propio comando.",
      login: "¿Durante cuánto tiempo dejar de preguntar por los inicios de sesión de este aviso? Si cambia una página, un usuario, un formulario o una contraseña guardada, vuelve a preguntar.",
    },
    choices: { "15m": "15 minutos", "1h": "1 hora", "8h": "8 horas", always: "Siempre" },
  },
  andMore: (n) => `y ${n} más`,
  destination: (op) => destinationText("es", op),
  source: (source, cwd) => sourceText("es", source, cwd),
  writes: (input) => ({
    title: input.rotate ? "zks: aprobar la rotación de un secreto" : "zks: aprobar el guardado de secretos",
    lines: writesLines("es", ES.buttons, input),
  }),
  run({ project, command, args, dir, variables, rememberable }) {
    return {
      title: "zks: aprobar ejecutar un comando con secretos",
      lines: [
        `zks quiere ejecutar un comando con ${one(variables.length, "valor", "valores")} del proyecto "${project}".`,
        `Comando: ${command}`,
        "Argumentos:",
        args,
        `Carpeta: ${dir}`,
        "Valores que recibirá:",
        ...variables.map((v) => `- ${v.name} (${v.secret ? "secreto" : "no secreto"}); valor: ${v.source}`),
        "",
        `Riesgo: el comando, y todo programa que inicie, puede leer estos valores. ${rememberable ? `"${ES.buttons.remember}" deja de preguntar, por el tiempo elegido, solo mientras el comando, sus valores y todos los archivos de la carpeta del proyecto sigan iguales. Los archivos que use de otras carpetas pueden cambiar sin preguntar.` : "zks pregunta cada vez."} Aprobar solo si se reconoce el comando; si no, elegir "${ES.buttons.deny}".`,
      ],
    };
  },
  deploy(i) {
    return {
      title: "zks: aprobar publicar en producción",
      lines: [
        `zks quiere construir el proyecto "${i.project}" y publicarlo en ${i.domain}, en producción en Vercel (proyecto ${i.projectId}, equipo ${i.teamId}).`,
        `Commit: ${i.commit} (rama ${i.branch}), "${i.subject}"`,
        `Carpeta: ${i.dir}`,
        i.variables.length > 0 || i.commitVariable ? "Valores que recibirá la construcción:" : "La construcción no recibe valores de zks.",
        ...i.variables.map((v) => `- ${v.name} (${v.secret ? "secreto" : "no secreto"}); valor: ${v.source}`),
        ...(i.commitVariable ? [`- ${i.commitVariable} (no secreto); valor: el commit de arriba`] : []),
        i.previous ? `Publicada ahora en ${i.domain}: ${i.previous}.` : "En producción no hay versión anterior: si la nueva falla, no hay nada que volver a poner.",
        i.healthUrl
          ? `Comprobación después de publicar: ${i.healthUrl}. ${i.previous ? `Si falla, zks vuelve a poner la versión anterior (${i.previous}).` : "Si falla, la versión nueva sigue publicada."}`
          : "Sin comprobación: zks no verifica el sitio después de publicar, así que no vuelve a poner nada.",
        "",
        `Riesgo: la construcción ejecuta el código de esta carpeta y sus dependencias, que pueden leer estos valores. Los visitantes siguen viendo la versión actual hasta que la nueva esté subida y confirmada. zks pregunta cada vez. Aprobar solo si se quiere publicar este commit ahora; si no, elegir "${ES.buttons.deny}".`,
      ],
    };
  },
  revokeDatabaseCredentials({ name, engine, database, host }) {
    return {
      title: "zks: aprobar eliminar accesos a la base de datos",
      lines: [
        `zks quiere eliminar todos los accesos temporales a la base de datos que creó para ${name} (${engine}, base ${database} en ${host}), incluso los que no han vencido.`,
        "Las aplicaciones que usen alguno pierden el acceso ahora mismo.",
      ],
    };
  },
  promptValue: (name) => ({ title: "zks: escribir un secreto", lines: [`Escriba el valor de ${name}. Está oculto y el agente nunca lo ve.`] }),
  promptToken: (account) => ({
    title: "zks: guardar un token",
    lines: [`Pegue el token de ${account}. Se guarda en el Llavero de macOS y no se vuelve a mostrar.`],
  }),
  deleteToken: (account) => ({
    title: "zks: aprobar borrar un token",
    lines: [`zks quiere borrar del Llavero el token guardado de ${account}. Hasta que se guarde de nuevo (zks auth set ${account}), zks no podrá usar ${account}.`],
  }),
  unprotect: (items) => ({
    title: "zks: aprobar quitar una protección",
    lines: [
      `zks quiere quitar la protección de ${one(items.length, "secreto guardado", "secretos guardados")} en el Llavero:`,
      ...items.map((item) => `- ${item}`),
      "",
      `Riesgo: después, cualquier programa de esta Mac que se ejecute con su usuario podrá leerlos sin preguntar. Aprobar solo si alguna herramienta propia necesita leerlos por su cuenta; si no, elegir "${ES.buttons.deny}".`,
    ],
  }),
  importAudit(i) {
    return {
      title: "zks: aprobar agregar entradas de auditoría",
      lines: [
        `zks quiere agregar ${one(i.count, "entrada", "entradas")} de un archivo a su historial de auditoría (la lista de lo que hizo zks).`,
        `Proyectos: ${i.projects}`,
        `Hecho por: ${i.actors}`,
        `Período: de ${i.from} a ${i.to}`,
        `Acciones: ${i.actions}`,
        `Cómo dice el archivo que se aprobaron: ${i.approvals}`,
        "El archivo continúa el historial actual sin huecos ni cambios.",
        `Riesgo: las entradas se agregan tal cual. Aprobar solo un archivo de confianza; si no, elegir "${ES.buttons.deny}".`,
      ],
    };
  },
  restoreAudit(i) {
    return {
      title: "zks: aprobar restaurar una copia de seguridad",
      lines: [
        "zks quiere REEMPLAZAR su historial de auditoría, su lista de lugares recordados y su control contra alteraciones por los de una copia de seguridad.",
        ...(i.divergenceAt
          ? [
              `ADVERTENCIA: el historial de la copia difiere del actual desde la entrada ${i.divergenceAt.record}. Al aprobar se descartan las entradas locales desde ese punto (${i.divergenceAt.lost} de ${i.divergenceAt.total}).`,
            ]
          : []),
        ...(i.compareFailed ? ["ADVERTENCIA: no se pudo comparar el historial local con la copia. Al aprobar podrían descartarse entradas locales."] : []),
        ...(i.backupOlder ? ["ADVERTENCIA: la copia es MÁS ANTIGUA que el historial local. Se perderán algunas entradas."] : []),
        `Copia: ${one(i.backupRecords, "entrada de auditoría", "entradas de auditoría")} y ${one(i.placesCount, "lugar recordado", "lugares recordados")}:`,
        ...i.places.map((p) => `  ${p}`),
        ...(i.morePlaces > 0 ? [`  y ${i.morePlaces} más`] : []),
        `Ahora: ${one(i.currentRecords, "entrada de auditoría", "entradas de auditoría")}.`,
        `Riesgo: esto no se puede deshacer. Aprobar solo si la copia fue elegida a conciencia; si no, elegir "${ES.buttons.deny}".`,
      ],
    };
  },
  configChange(change) {
    const title = "zks: aprobar un cambio de configuración";
    switch (change.kind) {
      case "set-capture-profile":
        return {
          title,
          lines: [
            `zks quiere hacer sus capturas de sitios web en el perfil de navegador separado "${change.value}" (ajuste capture-profile).`,
            `Aprobar solo si ese perfil fue creado para zks; si no, elegir "${ES.buttons.deny}".`,
          ],
        };
      case "set-sheets-webhook":
        return {
          title,
          lines: [
            `zks quiere enviar una copia de su historial de auditoría (nombres, lugares y horas, nunca valores) a esta dirección de Google Sheets: ${change.value}`,
            `Aprobar solo si la dirección es propia; si no, elegir "${ES.buttons.deny}".`,
          ],
        };
      case "unset-capture-profile":
        return { title, lines: ["zks quiere dejar de usar un perfil de navegador separado para las capturas (ajuste capture-profile)."] };
      case "unset-sheets-webhook":
        return { title, lines: ["zks quiere dejar de enviar una copia de su historial de auditoría a Google Sheets (ajuste sheets-webhook)."] };
    }
  },
  replaceFromClipboard: (store) => ({
    title: "zks: aprobar reemplazar un secreto guardado",
    lines: [
      `zks quiere REEMPLAZAR el secreto guardado en el Llavero como ${store} por lo que hay en el portapapeles.`,
      "El valor actual se sobrescribe. zks borra el portapapeles después.",
    ],
  }),
  storeClipboard: (store) => ({
    title: "zks: aprobar guardar el portapapeles",
    lines: [`zks quiere guardar en el Llavero, como ${store}, lo que hay en el portapapeles.`, "zks borra el portapapeles después."],
  }),
  replaceFromFile: (store, file, bytes) => ({
    title: "zks: aprobar reemplazar un secreto guardado",
    lines: [
      `zks quiere REEMPLAZAR el secreto guardado en el Llavero como ${store} por el contenido del archivo ${file} (${bytes} bytes).`,
      "El valor actual se sobrescribe. zks borra el archivo después.",
    ],
  }),
  storeFile: (store, file, bytes) => ({
    title: "zks: aprobar guardar un archivo",
    lines: [`zks quiere guardar en el Llavero, como ${store}, el contenido del archivo ${file} (${bytes} bytes).`, "zks borra el archivo después."],
  }),
  fillStored: ({ store, origin, from: raw, changed }) => {
    const from = placeOf("es", raw);
    return {
      title: "zks: aprobar escribir un secreto guardado",
      lines: [
        `zks quiere escribir el secreto guardado como ${store} en el sitio web ${origin}.`,
        changed
          ? `Se guardó desde ${from}, pero se modificó después. Aprobar solo si se espera en este sitio web.`
          : `Se guardó desde ${from}. Aprobar solo si se espera en este sitio web.`,
      ],
    };
  },
  replaceFromBrowser({ store, mode, where }) {
    const place =
      where.isolated
        ? `${where.origin ?? "la página actual"} (perfil de navegador separado ${where.profile})`
        : `${where.origin ?? "la página actual (sitio web sin verificar)"} (ventana del navegador ${where.space}, página ${where.page})`;
    return {
      title: "zks: aprobar reemplazar un secreto guardado",
      lines: [
        `zks quiere REEMPLAZAR el secreto guardado en el Llavero como ${store}.`,
        mode === "read" ? `El valor nuevo se lee de ${place}.` : `El valor nuevo es una contraseña aleatoria creada por zks y escrita en ${place}.`,
      ],
    };
  },
  login(i) {
    const browser = i.browser.isolated
      ? `el perfil de navegador separado ${i.browser.profile}`
      : `ventana del navegador ${i.browser.space}, página ${i.browser.page}`;
    return {
      title: "zks: aprobar iniciar sesión en un sitio web",
      lines: [
        `zks quiere iniciar sesión en ${i.origin}.`,
        `Página: ${i.url}`,
        `Usuario: ${i.user}`,
        `Contraseña: la guardada en el Llavero como ${i.item}. zks la escribe en el campo de contraseña y envía el formulario.`,
        i.changed ? `Se guardó desde ${placeOf("es", i.from)}, pero se modificó después.` : `Se guardó desde ${placeOf("es", i.from)}.`,
        ...(i.codeItem === undefined ? [] : [`Código de verificación: zks lo genera con el secreto guardado en el Llavero como ${i.codeItem} y lo escribe.`]),
        `Navegador: ${browser}. La sesión queda abierta ahí después.`,
        ...(i.rememberable && i.others.length > 0
          ? [
              `"${ES.buttons.remember}" también cubre estos inicios de sesión, que no empiezan ahora:`,
              ...i.others.map((o) => `- ${o.name}: usuario ${o.user}, página ${o.url}, contraseña guardada como ${o.item} (desde ${placeOf("es", o.from)}${o.changed ? ", pero se modificó después" : ""})${o.codeItem === undefined ? "" : `, código de verificación de ${o.codeItem}`}`),
            ]
          : []),
        i.rememberable
          ? `"${ES.buttons.remember}" deja de preguntar, por el tiempo elegido, mientras no cambien la página, el usuario, el formulario, la contraseña guardada ni el perfil del navegador. Hasta entonces zks puede volver a iniciar sesión sin preguntar: conviene para cuentas de prueba, no para cuentas reales.`
          : "zks pregunta cada vez.",
      ],
    };
  },
};

/** A language, or a function that finds it the first time a dialog needs it (see memoizedLanguage). */
export type LangSource = Lang | (() => Promise<Lang>);

export async function resolveLang(source: LangSource | undefined): Promise<Lang> {
  return typeof source === "function" ? source() : (source ?? "en");
}

/** The messages in the language of `source`; the language is looked up only now, when a dialog is about to be shown. */
export async function resolveMessages(source: LangSource | undefined): Promise<Messages> {
  return messagesFor(await resolveLang(source));
}

export function messagesFor(lang: Lang | undefined): Messages {
  return lang === "es" ? ES : EN;
}

/** The first language in `defaults read -g AppleLanguages` output ("es-AR", "en-US"...): Spanish or English. */
export function parseAppleLanguages(text: string): Lang {
  const first = text
    .split("\n")
    .map((line) => line.replace(/["',()\s]/g, ""))
    .find((line) => line.length > 0);
  return first !== undefined && /^es(?:[-_]|$)/i.test(first) ? "es" : "en";
}

/** Reads the Mac's preferred language once; any failure means English. A fixed path, never PATH. */
export async function detectLanguage(exec: Exec): Promise<Lang> {
  try {
    const res = await exec("/usr/bin/defaults", ["read", "-g", "AppleLanguages"], { timeoutMs: 3000 });
    return res.code === 0 ? parseAppleLanguages(res.stdout.toString("utf8")) : "en";
  } catch {
    return "en";
  }
}

/** Detects the language on first use and remembers it: `defaults` runs at most once per process, and never for a command without a dialog. */
export function memoizedLanguage(exec: Exec): () => Promise<Lang> {
  let found: Promise<Lang> | undefined;
  return () => (found ??= detectLanguage(exec));
}
