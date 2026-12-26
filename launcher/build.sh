#!/bin/sh
# Builds the two protected programs of zks on macOS; install.sh and test/launcher.test.ts use it.
#   build.sh node SOURCE OUT
#       A copy of node signed ad hoc with the hardened runtime and without get-task-allow, so a debugger of the same
#       user cannot read the memory of zks.
#   build.sh launcher APP HOME USER PATH DIGEST SERVICE SCRATCH OUT
#       launcher/main.swift with those values, launcher/loader.mjs and the signature of APP/bin/node compiled in. The
#       Keychain gives the key of the vault only to this exact program. It fails when macOS does not enforce which node may run. The values must be plain text without quotes or
#       backslashes (install.sh checks them); SCRATCH is a folder for its temporary files.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd -P)"

case "${1:-}" in
  node)
    # A clone takes no space or time where the disk can share the blocks.
    cp -c "$2" "$3" 2>/dev/null || cp "$2" "$3"
    chmod 755 "$3"
    fail() {
      printf '%s\n' "$1" >&2
      exit 1
    }
    works="process.exit(typeof (await import('node:module')).registerHooks === 'function' ? 0 : 3)"
    # The original first, so a node that is too old is not blamed on the signature.
    WHY="$(/usr/bin/env -i "$2" --disable-sigusr1 --input-type=module -e "$works" 2>&1)" ||
      fail "$2 is too old for the protected launcher or does not start: $(printf '%s' "$WHY" | head -n 1)"
    WHY="$(/usr/bin/codesign --force --sign - --options runtime --identifier zks-node --entitlements "$HERE/node.entitlements" "$3" 2>&1)" ||
      fail "$2 could not be signed: $(printf '%s' "$WHY" | head -n 1)"
    WHY="$(/usr/bin/env -i "$3" --disable-sigusr1 --input-type=module -e "$works" 2>&1)" ||
      fail "$2 does not run as a protected copy; one that loads libraries of its own folder, as the one of Homebrew does, cannot; use the node of nodejs.org: $(printf '%s' "$WHY" | head -n 1)"
    ;;
  launcher)
    # launcher HASH OUT: the launcher for the node with that code signature.
    compile() {
      {
        cat <<CONFIG
enum Config {
  static let app = "$APP"
  static let home = "$USER_HOME"
  static let user = "$USER_NAME"
  static let path = "$SAFE_PATH"
  static let digest = "$DIGEST"
  static let service = "$SERVICE"
  static let node = "$1"
  static let loader = #"""
CONFIG
        cat "$HERE/loader.mjs"
        printf '"""#\n}\n'
      } >"$SCRATCH/config.swift"
      /usr/bin/xcrun swiftc -O -suppress-warnings -module-name zks -o "$2" "$HERE/main.swift" "$SCRATCH/config.swift" >&2
      /usr/bin/codesign --force --sign - --options runtime --identifier zks-launcher "$2" >&2
    }
    APP="$2" USER_HOME="$3" USER_NAME="$4" SAFE_PATH="$5" DIGEST="$6" SERVICE="$7" SCRATCH="$8"
    NODE_HASH="$(/usr/bin/codesign -d -vvv "$APP/bin/node" 2>&1 | sed -n 's/^CDHash=//p')"
    [ -n "$NODE_HASH" ] || { printf '%s\n' "$APP/bin/node has no signature" >&2; exit 1; }
    # The proof that this macOS enforces it: a launcher for any other node must be ended by the system (137, SIGKILL).
    compile 0000000000000000000000000000000000000000 "$SCRATCH/wrong"
    STATUS=0
    "$SCRATCH/wrong" --version >/dev/null 2>&1 || STATUS=$?
    if [ "$STATUS" != 137 ]; then
      printf '%s\n' "this macOS does not refuse another program in the place of node (exit $STATUS); zks vault needs macOS 14.4 or newer" >&2
      exit 1
    fi
    compile "$NODE_HASH" "$9"
    ;;
  *)
    printf 'usage: build.sh node SOURCE OUT | launcher APP HOME USER PATH DIGEST SERVICE SCRATCH OUT\n' >&2
    exit 2
    ;;
esac
