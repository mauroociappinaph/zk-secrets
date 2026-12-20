import { join, resolve as resolvePath } from "node:path";
import type { Exec } from "../platform/exec.ts";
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
  approveAlways: string;
  cancel: string;
  save: string;
}

/** One write of an apply or rotate, as the dialog lists it. */
export interface WriteLine {
  name: string;
  secret: boolean;
  destination: string;
  source: string;
  isNew: boolean;
}

export interface RunDialogInput {
  project: string;
  command: string;
  args: string;
  dir: string;
  variables: Array<{ name: string; secret: boolean; source: string }>;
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
  from: string;
  changed: boolean;
  /** Isolated browser profile id, or the browser window the page lives in. */
  browser: { isolated: true; profile: string } | { isolated: false; space: string; page: string };
}

export type ConfigChange =
  | { kind: "set-capture-profile"; value: string }
  | { kind: "set-sheets-webhook"; value: string }
  | { kind: "unset-capture-profile" }
  | { kind: "unset-sheets-webhook" };

export interface Messages {
  buttons: Buttons;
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
    anyNew: boolean;
  }): Dialog;
  run(input: RunDialogInput): Dialog;
  revokeDatabaseCredentials(input: { name: string; engine: string; database: string; host: string }): Dialog;
  promptValue(name: string): Dialog;
  promptToken(account: string): Dialog;
  deleteToken(account: string): Dialog;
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

/** Where an item came from; "unknown" is what the audit log says when no capture is recorded. */
const placeOf = (lang: Lang, from: string): string =>
  from === "unknown" ? (lang === "es" ? "un lugar desconocido" : "an unknown place") : from;

const one = (n: number, singular: string, plural: string): string => `${n} ${n === 1 ? singular : plural}`;

function generateText(lang: Lang, source: GenerateSource): string {
  const format = source.format ?? "random";
  const en = lang === "en";
  switch (format) {
    case "random":
      return en
        ? `a NEW random value made by zks (${source.bytes ?? 32} bytes), different every time`
        : `un valor aleatorio NUEVO creado por zks (${source.bytes ?? 32} bytes), distinto cada vez`;
    case "password":
      return en
        ? `a NEW password made by zks (${source.length ?? PASSWORD_DEFAULT_LENGTH} characters), different every time`
        : `una contraseña NUEVA creada por zks (${source.length ?? PASSWORD_DEFAULT_LENGTH} caracteres), distinta cada vez`;
    case "rsa-private-key":
      return en
        ? `a NEW RSA private key made by zks (${source.bits ?? RSA_DEFAULT_BITS} bits), different every time`
        : `una clave privada RSA NUEVA creada por zks (${source.bits ?? RSA_DEFAULT_BITS} bits), distinta cada vez`;
    case "uuid":
      return en ? "a NEW random identifier (UUID) made by zks, different every time" : "un identificador aleatorio (UUID) NUEVO creado por zks, distinto cada vez";
    case "jwt-secret":
      return en
        ? "a NEW signing key for login tokens (JWT) made by zks, different every time"
        : "una clave NUEVA para firmar tokens de inicio de sesión (JWT) creada por zks, distinta cada vez";
    case "ed25519-private-key":
      return en
        ? "a NEW Ed25519 private key made by zks, different every time"
        : "una clave privada Ed25519 NUEVA creada por zks, distinta cada vez";
  }
}

function sourceText(lang: Lang, source: SourceSpec | undefined, cwd: string): string {
  const en = lang === "en";
  if (!source) return en ? "a fixed value from the policy file" : "un valor fijo del archivo de política";
  switch (source.kind) {
    case "op":
      return en ? `read from 1Password (${source.ref})` : `leído de 1Password (${source.ref})`;
    case "keychain":
      return en
        ? `read from the Keychain (saved as ${source.service}/${source.account})`
        : `leído del Llavero (guardado como ${source.service}/${source.account})`;
    case "prompt":
      return en ? "typed by you in a hidden box" : "escrito por usted en un cuadro oculto";
    case "clipboard":
      return en ? "taken from the clipboard (cleared afterwards if unchanged)" : "tomado del portapapeles (se borra después si no cambió)";
    case "generate":
      return generateText(lang, source);
    case "dotenv": {
      const file = resolvePath(cwd, source.path);
      return en
        ? `read from the file ${file}${source.key ? ` (entry ${source.key})` : ""}`
        : `leído del archivo ${file}${source.key ? ` (entrada ${source.key})` : ""}`;
    }
    case "db-credential": {
      const engine = source.engine ?? "postgres";
      const port = source.port ? `:${source.port}` : "";
      return en
        ? `a NEW temporary database login (${engine} ${source.database} on ${source.host}${port}, admin ${source.username}, valid ${source.ttl ?? "1h"}, ${source.grants ?? "read"} access, encryption ${source.tls ?? "require"})`
        : `un acceso NUEVO y temporal a la base de datos (${engine} ${source.database} en ${source.host}${port}, admin ${source.username}, vigente ${source.ttl ?? "1h"}, acceso ${source.grants ?? "read"}, cifrado ${source.tls ?? "require"})`;
    }
    case "public-key":
      return en ? `the public key of ${source.of}` : `la clave pública de ${source.of}`;
    case "template":
      return en ? `built from ${dependenciesOf(source).join(", ")}` : `armado con ${dependenciesOf(source).join(", ")}`;
  }
}

function destinationText(lang: Lang, op: Operation): string {
  const en = lang === "en";
  const target = op.target;
  switch (target.provider) {
    case "vercel": {
      const envs = target.environments.join(" + ");
      return en
        ? `Vercel, project ${target.projectId}${target.teamId ? `, team ${target.teamId}` : ""}, ${target.environments.length === 1 ? "environment" : "environments"} ${envs}${target.gitBranch ? `, branch ${target.gitBranch}` : ""}`
        : `Vercel, proyecto ${target.projectId}${target.teamId ? `, equipo ${target.teamId}` : ""}, ${target.environments.length === 1 ? "entorno" : "entornos"} ${envs}${target.gitBranch ? `, rama ${target.gitBranch}` : ""}`;
    }
    case "aws-ssm":
    case "aws-sm": {
      const service = target.provider === "aws-ssm" ? "AWS Parameter Store" : "AWS Secrets Manager";
      return en
        ? `${service}, region ${target.region}, name ${target.prefix}${op.name}` +
            `${target.roleArn ? `, access role ${target.roleArn}` : ""}${target.profile ? `, profile ${target.profile}` : ""}` +
            `${target.kmsKeyId ? `, encryption key ${target.kmsKeyId}` : ""}`
        : `${service}, región ${target.region}, nombre ${target.prefix}${op.name}` +
            `${target.roleArn ? `, rol de acceso ${target.roleArn}` : ""}${target.profile ? `, perfil ${target.profile}` : ""}` +
            `${target.kmsKeyId ? `, clave de cifrado ${target.kmsKeyId}` : ""}`;
    }
    case "github": {
      const sensitive = op.variable.sensitive;
      return en
        ? `GitHub, repository ${target.repo}${target.environment ? `, environment ${target.environment}` : ""}, saved as a ${sensitive ? "secret" : "variable"}`
        : `GitHub, repositorio ${target.repo}${target.environment ? `, entorno ${target.environment}` : ""}, guardado como ${sensitive ? "secreto" : "variable"}`;
    }
    case "railway":
      return en
        ? `Railway, project ${target.projectId}, environment ${target.environmentId}${target.serviceId ? `, service ${target.serviceId}` : ""}`
        : `Railway, proyecto ${target.projectId}, entorno ${target.environmentId}${target.serviceId ? `, servicio ${target.serviceId}` : ""}`;
    case "supabase":
      return en ? `Supabase, project ${target.projectRef}` : `Supabase, proyecto ${target.projectRef}`;
    case "netlify":
      return en
        ? `Netlify, account ${target.accountId}${target.siteId ? `, site ${target.siteId}` : ""}, context ${target.context}`
        : `Netlify, cuenta ${target.accountId}${target.siteId ? `, sitio ${target.siteId}` : ""}, contexto ${target.context}`;
    case "docker-swarm":
      return en
        ? `Docker Swarm, secret ${op.name} on ${target.host}${target.replace === true ? " (replaces an existing one)" : ""}`
        : `Docker Swarm, secreto ${op.name} en ${target.host}${target.replace === true ? " (reemplaza uno existente)" : ""}`;
    case "compose":
      return en
        ? `the Docker Compose secret file ${join(target.dir, op.name)} (plain text on this Mac)`
        : `el archivo de secreto de Docker Compose ${join(target.dir, op.name)} (texto sin cifrar en este Mac)`;
    case "dotenv":
      return en
        ? `file ${target.path} (plain text .env file)`
        : `archivo ${target.path} (archivo .env en texto sin cifrar)`;
    case "cpanel":
      return en
        ? `cPanel server ${target.origin}, file ${target.path}, account ${target.user}`
        : `servidor cPanel ${target.origin}, archivo ${target.path}, cuenta ${target.user}`;
  }
}

const EN: Messages = {
  buttons: {
    deny: "Deny",
    approve: "Approve",
    approveOnce: "Approve this time",
    approveAlways: "Always approve here",
    cancel: "Cancel",
    save: "Save",
  },
  andMore: (n) => `and ${n} more`,
  destination: (op) => destinationText("en", op),
  source: (source, cwd) => sourceText("en", source, cwd),
  writes({ project, writes, rotate, clipboard, anyNew }) {
    const header = rotate
      ? [
          `zks wants to rotate ${rotate.name} in project "${project}": a NEW value replaces the current one in ${one(writes.length, "place", "places")}.` +
            (rotate.rebuilt.length > 0 ? ` Values built from it (${rotate.rebuilt.join(", ")}) are rebuilt with the new value.` : ""),
          "The old value is NOT cancelled at the services: if it leaked, cancel it there too.",
        ]
      : [
          `zks wants to save ${one(writes.length, "value", "values")} for project "${project}". Values are never shown here. Approve only if you asked for this.`,
        ];
    const lines = [...header, ""];
    for (const w of writes) {
      lines.push(`- ${w.name} (${w.secret ? "secret" : "not secret"}) -> ${w.destination}. Value: ${w.source}.${w.isNew ? " [NEW place]" : ""}`);
    }
    if (clipboard.length > 0) lines.push("", `This reads the clipboard: ${clipboard.join(", ")}.`);
    if (anyNew) {
      lines.push(
        "",
        `"${EN.buttons.approveAlways}": saves now and never asks again for the places marked NEW (their whole team, owner, project or AWS account), in every project. Undo it with: zks trust remove. "${EN.buttons.approveOnce}" asks again next time.`,
      );
    }
    return { title: rotate ? "zks: approve a secret rotation" : "zks: approve saving secrets", lines };
  },
  run({ project, command, args, dir, variables }) {
    return {
      title: "zks: approve running a command with secrets",
      lines: [
        `zks wants to run a command with ${one(variables.length, "value", "values")} from project "${project}".`,
        `Command: ${command}`,
        "Arguments:",
        args,
        `Folder: ${dir}`,
        "Values it will receive:",
        ...variables.map((v) => `- ${v.name} (${v.secret ? "secret" : "not secret"}): ${v.source}`),
        "",
        `Risk: the command, and every program it starts, can read these values. zks asks every time. Approve only if you recognize the command; otherwise choose "${EN.buttons.deny}".`,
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
        "zks wants to REPLACE its audit log, its list of always-approved places and its tamper check with the ones in a backup.",
        // Warnings come first: the dialog cap must never be what drops them.
        ...(i.divergenceAt
          ? [
              `WARNING: the backup's history differs from this log at record ${i.divergenceAt.record}. Approving discards the local records from that point (${i.divergenceAt.lost} of ${i.divergenceAt.total}).`,
            ]
          : []),
        ...(i.compareFailed ? ["WARNING: the local log could not be compared with the backup. Approving may discard local records."] : []),
        ...(i.backupOlder ? ["WARNING: the backup is OLDER than the local log. Some records will be lost."] : []),
        `Backup: ${one(i.backupRecords, "audit record", "audit records")} and ${one(i.placesCount, "always-approved place", "always-approved places")}:`,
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
        `Browser: ${browser}. The login stays open there afterwards.`,
        "zks asks every time.",
      ],
    };
  },
};

const ES: Messages = {
  buttons: {
    deny: "Rechazar",
    approve: "Aprobar",
    approveOnce: "Aprobar solo esta vez",
    approveAlways: "Aprobar siempre aquí",
    cancel: "Cancelar",
    save: "Guardar",
  },
  andMore: (n) => `y ${n} más`,
  destination: (op) => destinationText("es", op),
  source: (source, cwd) => sourceText("es", source, cwd),
  writes({ project, writes, rotate, clipboard, anyNew }) {
    const header = rotate
      ? [
          `zks quiere rotar ${rotate.name} en el proyecto "${project}": un valor NUEVO reemplaza al actual en ${one(writes.length, "lugar", "lugares")}.` +
            (rotate.rebuilt.length > 0 ? ` Los valores armados con él (${rotate.rebuilt.join(", ")}) se rehacen con el valor nuevo.` : ""),
          "El valor anterior NO se anula en los servicios: si se filtró, también hay que anularlo allí.",
        ]
      : [
          `zks quiere guardar ${one(writes.length, "valor", "valores")} del proyecto "${project}". Aquí nunca se muestran los valores. Aprobar solo si fue usted quien lo pidió.`,
        ];
    const lines = [...header, ""];
    for (const w of writes) {
      lines.push(`- ${w.name} (${w.secret ? "secreto" : "no secreto"}) -> ${w.destination}. Valor: ${w.source}.${w.isNew ? " [LUGAR NUEVO]" : ""}`);
    }
    if (clipboard.length > 0) lines.push("", `Esto lee el portapapeles: ${clipboard.join(", ")}.`);
    if (anyNew) {
      lines.push(
        "",
        `"${ES.buttons.approveAlways}": guarda ahora y no vuelve a preguntar por los lugares marcados como NUEVO (todo su equipo, dueño, proyecto o cuenta de AWS), en todos los proyectos. Se deshace con: zks trust remove. "${ES.buttons.approveOnce}" vuelve a preguntar la próxima vez.`,
      );
    }
    return { title: rotate ? "zks: aprobar la rotación de un secreto" : "zks: aprobar el guardado de secretos", lines };
  },
  run({ project, command, args, dir, variables }) {
    return {
      title: "zks: aprobar ejecutar un comando con secretos",
      lines: [
        `zks quiere ejecutar un comando con ${one(variables.length, "valor", "valores")} del proyecto "${project}".`,
        `Comando: ${command}`,
        "Argumentos:",
        args,
        `Carpeta: ${dir}`,
        "Valores que recibirá:",
        ...variables.map((v) => `- ${v.name} (${v.secret ? "secreto" : "no secreto"}): ${v.source}`),
        "",
        `Riesgo: el comando, y todo programa que inicie, puede leer estos valores. zks pregunta cada vez. Aprobar solo si se reconoce el comando; si no, elegir "${ES.buttons.deny}".`,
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
  importAudit(i) {
    return {
      title: "zks: aprobar agregar registros de auditoría",
      lines: [
        `zks quiere agregar ${one(i.count, "registro", "registros")} de un archivo a su registro de auditoría (la lista de lo que hizo zks).`,
        `Proyectos: ${i.projects}`,
        `Hecho por: ${i.actors}`,
        `Período: de ${i.from} a ${i.to}`,
        `Acciones: ${i.actions}`,
        `Cómo dice el archivo que se aprobaron: ${i.approvals}`,
        "El archivo continúa el registro actual sin huecos ni cambios.",
        `Riesgo: los registros se agregan tal cual. Aprobar solo un archivo de confianza; si no, elegir "${ES.buttons.deny}".`,
      ],
    };
  },
  restoreAudit(i) {
    return {
      title: "zks: aprobar restaurar una copia de seguridad",
      lines: [
        "zks quiere REEMPLAZAR su registro de auditoría, su lista de lugares siempre aprobados y su control contra alteraciones por los de una copia de seguridad.",
        ...(i.divergenceAt
          ? [
              `ADVERTENCIA: la historia de la copia difiere de este registro en el registro ${i.divergenceAt.record}. Al aprobar se descartan los registros locales desde ese punto (${i.divergenceAt.lost} de ${i.divergenceAt.total}).`,
            ]
          : []),
        ...(i.compareFailed ? ["ADVERTENCIA: no se pudo comparar el registro local con la copia. Al aprobar podrían descartarse registros locales."] : []),
        ...(i.backupOlder ? ["ADVERTENCIA: la copia es MÁS ANTIGUA que el registro local. Se perderán algunos registros."] : []),
        `Copia: ${one(i.backupRecords, "registro de auditoría", "registros de auditoría")} y ${one(i.placesCount, "lugar siempre aprobado", "lugares siempre aprobados")}:`,
        ...i.places.map((p) => `  ${p}`),
        ...(i.morePlaces > 0 ? [`  y ${i.morePlaces} más`] : []),
        `Ahora: ${one(i.currentRecords, "registro de auditoría", "registros de auditoría")}.`,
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
            `zks quiere enviar una copia de su registro de auditoría (nombres, lugares y horas, nunca valores) a esta dirección de Google Sheets: ${change.value}`,
            `Aprobar solo si la dirección es propia; si no, elegir "${ES.buttons.deny}".`,
          ],
        };
      case "unset-capture-profile":
        return { title, lines: ["zks quiere dejar de usar un perfil de navegador separado para las capturas (ajuste capture-profile)."] };
      case "unset-sheets-webhook":
        return { title, lines: ["zks quiere dejar de enviar una copia de su registro de auditoría a Google Sheets (ajuste sheets-webhook)."] };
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
        `Navegador: ${browser}. La sesión queda abierta ahí después.`,
        "zks pregunta cada vez.",
      ],
    };
  },
};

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
