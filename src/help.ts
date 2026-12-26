export const HELP_TEXT = `zks - zero-knowledge secrets and env vars for Vercel, AWS, GitHub, Railway, Supabase, Netlify and Docker

Secret values never pass through argv, stdout, logs or the agent. zks reads them from a
source (1Password, Keychain, hidden dialog, clipboard, generator or dotenv file) and writes them straight
to the provider after you approve a native dialog (Deny / Approve this time / Remember...;
in Spanish on a Mac set to Spanish); the exact values you chose "Remember..." for at a place (15 minutes, 1 hour, 8 hours or always) and an
exact \`zks run\` command you chose it for (15 minutes or 1 hour) skip the dialog. Output is JSON with metadata only.

Usage:
  zks init [--policy FILE] [--project NAME] [--detect] [--template NAME]
                                              Create a zks.policy.json template; --detect reads .env.example,
                                              vercel.json, railway.toml, netlify.toml, docker-compose.yml
                                              and drafts targets and variables automatically;
                                              --template: nextjs, rails, django, node, generic
  zks validate [--policy FILE]                Check the policy
  zks plan [--policy FILE] [--only A,B] [--target t1,t2] [--env ENV] [--group G]
                                              List the writes apply would make (no network)
  zks apply [--policy FILE] [--only A,B] [--target t1,t2] [--env ENV] [--group G] [--agent LABEL]
                                              Ask for approval, then write values to providers
  zks rotate NAME [--target t1,t2] [--env ENV] [--group G] [--policy FILE]
                                              Write a NEW value of a generated variable to its targets
                                              and its derived variables; always asks (no revocation)
                                              --target must cover every derived variable's targets
  zks rotate NAME --check [--target t1,t2] [--env ENV] [--group G] [--policy FILE]
                                              Ask each destination of NAME and its derived variables
                                              when it last changed (metadata, never a value) vs the
                                              last audited write: current, stale, missing or unknown;
                                              no dialog, no write, no audit; exit 0 only if all current
  zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]
                                              Run one command with the variables as its env vars only;
                                              asks (shows command, args, dir, names) unless you chose
                                              "Remember..." for this exact command (15 minutes or 1 hour);
                                              exits with the command's code and prints nothing of its own
  zks dev [--policy FILE] -- <command> [args...]
                                              Find the dotenv target (prefers "dev" or "local") and run
                                              the command with all variables targeting it; asks like run
  zks deploy [--policy FILE] [--agent LABEL]  Publish the current commit in production on Vercel, as "deploy" in
                                              the policy says; always asks (project, commit, values, health URL).
                                              Needs a clean folder, a commit in origin/<branch> and that exact
                                              Vercel CLI. Builds with the listed variables (never the Vercel
                                              token), refuses source maps and secrets in the output, uploads,
                                              promotes, checks healthUrl and restores the previous version if
                                              it fails (exit 1). JSON says what is live; CLI output on stderr
  zks check [--policy FILE] [--project P]
                                              Check that all variables exist in all their target
                                              destinations (audit log); exit 0 if all present, 1 if any missing
  zks inventory [--project P] [--policy FILE] [--older-than <N>d] [--env ENV] [--group G]
                                              Which variable is in which destination, how old,
                                              and how to renew each (renew: rotate, source or edit;
                                              audit log metadata, no network); --older-than keeps
                                              writes older than N days (1-3650) and never-written ones
  zks where NAME [--policy FILE]              Every project file that names NAME (whole word; git ls-files
                                              or a walk; never a line of text): managed (a policy target
                                              of NAME writes it), unmanaged (zks does not know it) and
                                              consumers (code, scripts); read-only, exit 0
  zks auth status                             Show which provider tokens are in the Keychain
  zks auth set <vercel|railway|supabase|netlify|sheets-hmac|cpanel_<user>_<host>[_<port>]>
                                              Store a token through a hidden dialog
  zks auth delete <vercel|railway|supabase|netlify|sheets-hmac|cpanel_<user>_<host>[_<port>]>
  zks capture read --space ID --page LABEL --selector CSS --store SERVICE/ACCOUNT [--click SELECTOR] [--origin ORIGIN]
                                              In an ego-browser page: click, read the token element
                                              into the Keychain, blank it (value never shown)
  zks capture fill --space ID --page LABEL --selector CSS (--store SERVICE/ACCOUNT (--generate BYTES
                   | --generate-password LENGTH [--symbols CHARS]) | --from SERVICE/ACCOUNT) --origin ORIGIN
                                              Fill a new random (16-128 bytes) or a stored password
                                              into one password input of an ego-browser page; --from
                                              into another origin than the item came from asks first;
                                              --generate-password: 12-128 characters with an upper, a
                                              lower, a digit and a symbol, symbols only from --symbols
                                              (1-32 distinct ASCII punctuation; default !#$%&()*+,-./:;<=>?@[]^_{|}~)
  zks capture read --isolated --url URL --selector CSS --store SERVICE/ACCOUNT [--click SELECTOR] --origin ORIGIN
  zks capture fill --isolated --url URL --selector CSS (--store SERVICE/ACCOUNT (--generate BYTES
                   | --generate-password LENGTH [--symbols CHARS]) | --from SERVICE/ACCOUNT) --origin ORIGIN
                                              Same, in a space zks opens itself in the capture-profile
                                              (not the agent's session) at URL, closed afterwards
  zks capture login --origin ORIGIN --url URL --user USERNAME --user-selector CSS --password-selector CSS
                    --submit-selector SELECTOR --from SERVICE/ACCOUNT [--success-selector CSS] [--recipe NAME]
                    [--agent LABEL] (--isolated | --space ID --page LABEL)
                    [--totp-from SERVICE/ACCOUNT --code-selector CSS [--code-submit-selector SELECTOR]]
                                              Log the browser into a site: sets the user field, types the
                                              stored password (never shown), submits. Asks first, unless you
                                              remembered that exact login for 15 minutes or 1 hour.
                                              Exit 0 with loggedIn true, or false with pending 2fa|captcha|
                                              unknown (the human finishes in the browser; --isolated keeps
                                              that page open and adds space and page); login_redirected
                                              (exit 1) when the page leaves --origin.
                                              --totp-from: Keychain item with the base32 secret of the site's
                                              verification codes; zks makes the 6-digit code and types it into
                                              --code-selector, with the same approval (code never shown);
                                              without --code-submit-selector the page submits it by itself
  zks capture login --name NAME [--with NAME,NAME] [--policy FILE] [--agent LABEL] (--isolated | --space ID --page LABEL)
                                              Same, for a login declared in "logins" of the policy; the dialog
                                              also lists the ones of --with, so Remember... covers them all.
                                              Approving only this time covers just NAME
  zks capture clipboard --store SERVICE/ACCOUNT
                                              Store the macOS clipboard in a Keychain item (one trailing
                                              newline dropped), then clear the clipboard if unchanged;
                                              always asks first; length only
  zks capture file --store SERVICE/ACCOUNT PATH
                                              Store a downloaded key file (regular, not a symlink, 1-65536
                                              bytes of UTF-8 text, inside ~/Downloads or a current
                                              directory below your home, never through a hidden
                                              directory) in a Keychain item exactly as read, then delete
                                              the file; always asks first (path, size, store); length only;
                                              the file is kept on any failure (fileDeleted false if unlink failed)
  zks capture recipes                         List login recipes (hostgator, cpanel, github, vercel, railway,
                                              supabase, netlify, cloudflare, hostinger); --recipe NAME fills
                                              the flags not given; verified:false = not yet confirmed on a
                                              real login
  zks audit list [--limit N] [--project P]    Show audit records (metadata only)
  zks audit verify                            Check the audit hash chain
  zks audit sync                              Push pending audit records to Google Sheets
  zks audit export [--output FILE] [--format json|jsonl] [--project P]
                                              Export audit records to file or stdout (json or jsonl format)
  zks audit import --input FILE [--project P]   Append records exported by 'audit export' (oldest or newest first).
                                              They must form a valid hash chain that continues the local head,
                                              or nothing is written; always asks first. Records keep their
                                              original ts, actors and hashes (they are appended verbatim, not
                                              re-chained) and the import itself is audited; --project requires
                                              every record to belong to that project
  zks audit backup --output FILE              Backup audit.db, trust.json, and the Keychain anchor to a tarball
                                              (the anchor is staged in a private temp dir, removed afterwards)
  zks audit restore --input FILE              Restore from a backup: verifies the audit chain against the backup's
                                              anchor and trust.json against this machine's Keychain key, then asks
                                              first (lists the trusted destinations coming back). The backup is verified
                                              before anything is touched; the log is then replaced in one SQLite
                                              transaction on the live audit.db, committed after the anchor and trust.json
                                              are written. A concurrent zks process waits up to 5 s; if the restore holds
                                              the lock longer (e.g. a Keychain prompt) its audit append fails with
                                              "database is locked" and nothing is written to a lost file. A denial, or
                                              a log that changed after you approved, changes nothing; a failing step puts
                                              back the log and trust.json and returns the anchor to its old value (it
                                              moves up to the log's head only if the log verified against it)
  zks db-credential sweep NAME [--all] [--policy FILE]
                                              Drop the expired database users zks created for the
                                              db-credential variable NAME; --all drops every one now
                                              (revoke, asks first). Prints user names only; audited
                                              (action revoke, user=<name> per record, no passwords). The
                                              housekeeping sweep inside apply is not audited
  zks vault status                            Say whether other programs can read the Keychain items zks knows:
                                              state off, on, locked or unsupported, and the names of the
                                              protected and plain ones (never a value)
  zks vault on                                Make the key of the vault, which macOS gives only to the zks
                                              launcher. New items and the trust and audit keys of zks are
                                              protected from then on; remembered approvals ask once more.
                                              Like protect, it refuses while an older zks runs
  zks vault protect SERVICE/ACCOUNT... | --all [--except SERVICE/ACCOUNT,...]
                                              Encrypt items with that key, checking each one and putting the
                                              old value back on any failure; --all: every item of vault
                                              status, the tokens of zks included. Another tool that reads the
                                              item by itself then gets only encrypted text
  zks vault unprotect SERVICE/ACCOUNT...      Make items readable by every program again; always asks
  zks vault unlock                            After an upgrade macOS gives the key to the new launcher only once
                                              you type the login password and choose "Always Allow"
  zks trust list                              Show trusted destinations, the values each one covers (another
                                              value, or another source for the same name, asks again), and
                                              remembered commands and logins
  zks trust remove <key>                      Stop trusting a destination (every value), command or login (no dialog needed)
  zks config show
  zks config set sheets-webhook <url>         Apps Script /exec URL for the audit mirror
  zks config unset sheets-webhook
  zks config set capture-profile <profileId>  Separate ego-browser profile for capture --isolated
  zks config unset capture-profile
  zks doctor [--fix]                          Check tools, tokens, audit and install integrity;
  zks completions <bash|zsh|fish>              Print a shell completion script
  zks mcp                                      Start a stdio MCP server exposing zks as tools
                                              (init, validate, plan, inventory, where, auth_status,
                                               audit_list, audit_verify, doctor, capture_recipes,
                                               version; apply and capture require a terminal dialog)
                                              --fix creates/chmods ~/.config/zks, ~/.local/state/zks
                                              (700) and their files (600) and lists what it cannot fix
  zks --version | zks help

Sources (variables.<NAME>.source.kind): op, keychain, prompt, clipboard, generate, dotenv, public-key, template.
  clipboard {}: macOS clipboard (pbpaste), one trailing newline dropped; one variable per policy. Always asks, even for
  trusted destinations. Cleared only if unchanged since the read: apply clears it once every write succeeded
  (clipboardCleared in the output; kept after a failed write for a retry); run clears it on read
  generate format: random (bytes, encoding), uuid, jwt-secret, password (length 12-128, lower, upper,
  digits, symbols), rsa-private-key (bits 2048|3072|4096), ed25519-private-key
  public-key {of: "VAR"}: public PEM of VAR's generated private key; may be sensitive: false
  template {template: "postgres://\${USER}:\${PASS:url}@\${HOST}/db"}: built in memory, $\${ is a literal \${
Non-sensitive env vars may use "value" instead of a source. Sensitive ones never can.
Targets (targets.<key>.provider): vercel, aws-ssm, aws-sm, github, railway, supabase, netlify, docker-swarm,
  compose, dotenv, cpanel.
  netlify {accountId, siteId?, context: all|production|deploy-preview|branch-deploy|dev}: token zks/netlify
  docker-swarm {host: unix:///path, replace?}: docker --host HOST secret create NAME - (value on
  stdin); unix:// must be a real socket, not a symlink (docker_host_invalid); no ssh://; an existing secret is
  secret_exists unless replace: true (rm, then create)
  compose {dir}: writes <dir>/<NAME> (mode 600, dir 700, no symlinks) for Compose secrets: file:
  dotenv {path}: upserts NAME="value" (escaped) in a .env* file, other lines kept, mode 600, atomic, no symlinks
  cpanel {origin, user, path}: upserts NAME="value" in an existing .env* file of a cPanel account (UAPI Fileman,
  value in the POST body, no redirects); a failed read writes nothing (cpanel_read_failed); token
  zks/cpanel_<user>_<host>[_<port>]
Run: the child gets HOME, USER, LOGNAME, LANG, PATH=<cwd>/node_modules/.bin:<fixed system PATH> and the
  selected variables (every policy variable without --only); a bare command name is looked up on that PATH.
  generated variables are skipped unless named: a generated variable, or one derived from it, in --only is a
  usage error (its value exists only at its destinations). Arguments over 300 characters: arguments_too_long.
  On success zks exits with the command's own code: a denial is the not_approved JSON on stdout (exit 3).
  Remember...: 15 minutes or 1 hour for one exact command. It asks again when the project, executable, arguments,
  folder, variables, their sources, a file or tool given as an argument (and its "#!" interpreter), or any file of
  the project folder (the Git work tree, node_modules included, .git excluded) change, also when the command
  itself changes it. A folder over 300,000 entries or 10 seconds is not remembered. A run without a dialog has an
  empty input. Files the command uses from other folders are not checked. A command that reads the clipboard or names a folder,
  a pipe or a file zks cannot read always asks. A change after the approval and before the start is command_changed (exit 1);
  the folder of a remembered command that cannot be checked again in time is folder_unchecked (exit 1).
  The command holds the values: \`zks run -- printenv\` shows them, so wrap single commands, never an agent session.
Deploy (deploy in the policy): {provider: "vercel", teamId, projectId, branch, domain: production host name, cli: "48.12.1",
  variables: [names], commitVariable?, healthUrl?}. Live means the version the Vercel alias of domain points to.
  Run it at the root of the repository, with dependencies installed and .vercel in .gitignore. Clipboard and
  generated variables are refused, and so is a secret under 8 characters (value_too_short).
  The build runs in a macOS sandbox: it cannot reach the Keychain, the zks folders, the token or your
  logins (Vercel CLI, AWS, gh, SSH, netrc, 1Password), start other apps, or write .git, LaunchAgents, /opt/homebrew
  or /usr/local (sandbox_unavailable: it could not start, nothing is built). ~/.npmrc stays readable.
  output_changed / output_unchecked: the output changed, or could not be read again, after its check; not published.
Capture: zks/<vercel|railway|supabase|netlify|sheets-hmac> only from their own site (--origin https://vercel.com,
https://railway.com, https://supabase.com, https://app.netlify.com, https://script.google.com);
zks/cpanel_<user>_<host>[_<port>] only with --origin https://<host>[:<port>]; never from the clipboard
or a file;
replacing an item asks first,
and a replaced item gets its old value back when the capture fails.

Vault: zks opens protected items by itself (vault_locked: the message says what helps; vault_damaged: the value was moved or
damaged, store it again; vault_key_missing: the key was deleted, so a new item is refused; old_zks_running: end that
process first). A write keeps an item protected or plain. --plain in capture read, fill, clipboard and file
leaves a NEW item readable by other programs, for a tool that reads the Keychain by itself. With the vault on, the
output of a capture says protected true or false.

Exit codes: 0 ok, 1 a write or check failed, 2 usage or policy error, 3 not approved.
`;
