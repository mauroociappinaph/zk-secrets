// The protected launcher of zks on macOS. build.sh compiles it with config.swift, which fixes the app, its digest, its
// node and the environment. The Keychain gives the master key of the vault only to this exact build. It prints the key
// nowhere.
//
// To run a command it starts a helper (this same program), waits until that is ready and becomes node, which first runs
// launcher/loader.mjs. macOS itself refuses any other program at that step. The helper reads the app once, compares
// those bytes with the digest, reads the key, waits until the launcher has become that node, and only then writes both
// to a pipe that only that process reads. So what runs is what was checked: a file changed on disk in between is not
// used, and no other program gets the key.
import CommonCrypto
import Darwin
import Foundation
import Security

func refuse(_ code: String, _ message: String) -> Never {
  print("{\n  \"ok\": false,\n  \"error\": {\n    \"code\": \"\(code)\",\n    \"message\": \"\(message)\"\n  }\n}")
  exit(1)
}

func notChecked() -> Never { refuse("start_failed", "zks could not check its files in time; nothing was run; try again") }
func modified() -> Never { refuse("install_modified", "the files of zks are not the ones that were installed; nothing was run; run ./install.sh again") }

// Who a process is, as the system knows it. These two calls have no public Swift declaration.

@_silgen_name("csops") func csops(_ pid: pid_t, _ operation: UInt32, _ result: UnsafeMutableRawPointer, _ size: Int) -> Int32
@_silgen_name("fork") func forkProcess() -> pid_t

struct Identity {
  /// Of the code signature of the running program. macOS ends a process whose memory does not match it.
  let codeHash: [UInt8]
  /// Changes with every program the process starts to run, and never repeats.
  let version: Int32
  /// The version its parent had when it made this process.
  let parentVersion: Int32
}

/// nil when the process is gone, is changing, was debugged, or its signature is not enforced.
func identity(_ pid: pid_t) -> Identity? {
  func versions() -> (Int32, Int32)? {
    // struct proc_uniqidentifierinfo: uuid (16), unique ids (8 + 8), version, version of the parent, reserved (16)
    var info = [UInt8](repeating: 0, count: 56)
    guard proc_pidinfo(pid, 17, 0, &info, 56) == 56 else { return nil }
    return info.withUnsafeBytes { ($0.load(fromByteOffset: 32, as: Int32.self), $0.load(fromByteOffset: 36, as: Int32.self)) }
  }
  var codeHash = [UInt8](repeating: 0, count: 20)
  var flags: UInt32 = 0
  guard let before = versions(), csops(pid, 0, &flags, 4) == 0, csops(pid, 5, &codeHash, 20) == 0, let after = versions(), before == after else { return nil }
  // CS_VALID, CS_HARD, CS_KILL and CS_RUNTIME, without CS_DEBUGGED.
  guard flags & 0x1001_0301 == 0x0001_0301 else { return nil }
  return Identity(codeHash: codeHash, version: before.0, parentVersion: before.1)
}

func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

// What macOS lets the launcher become.

typealias SetPolicy = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, UnsafePointer<CChar>, UnsafeMutableRawPointer, Int) -> Int32

/// Attributes that replace this process, as execve does, but only by the program with this code hash: macOS ends any
/// other before its first instruction. This is what Process.launchRequirement sends (macOS 14.4), which is no use here
/// because Process makes a child in a group of its own. nil when this macOS cannot do it.
func onlyNode() -> posix_spawnattr_t? {
  guard ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: 14, minorVersion: 4, patchVersion: 0)),
    let found = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_setmacpolicyinfo_np")
  else { return nil }
  // DER of LaunchCodeRequirement.allOf { CodeDirectoryHash(hash) }
  let requirement = bytes("7050020101b04b30090c046363617402010030090c04636f6d7002010130280c0472657173b020301e0c066364686173680414\(Config.node)30090c0476657273020101")
  // The attributes keep only the address, so this memory is never released.
  let kept = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: requirement.count)
  _ = kept.initialize(from: requirement)
  var attributes: posix_spawnattr_t?
  guard requirement.count == 82, posix_spawnattr_init(&attributes) == 0, posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETEXEC)) == 0,
    unsafeBitCast(found, to: SetPolicy.self)(&attributes, "AMFI", kept.baseAddress!, kept.count) == 0
  else { return nil }
  return attributes
}

func bytes(_ hex: String) -> [UInt8] {
  let digits = Array(hex.utf8)
  return stride(from: 0, to: digits.count - 1, by: 2).compactMap { UInt8(String(decoding: digits[$0...$0 + 1], as: UTF8.self), radix: 16) }
}

// The app: the same digest as digestTree() in src/platform/integrity.ts without its node, but a link or any other special file is refused.

/// Adds every file under folder, each folder in the order of its names; false when something is neither a file nor a folder.
func listFiles(_ folder: String, _ prefix: String, _ found: inout [String]) -> Bool {
  guard let dir = opendir(folder) else {
    noteResources()
    return false
  }
  var names: [(name: String, type: UInt8)] = []
  while let entry = readdir(dir) {
    let name = withUnsafePointer(to: &entry.pointee.d_name) {
      $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
    }
    if name != "." && name != ".." { names.append((name, entry.pointee.d_type)) }
  }
  closedir(dir)
  for (name, type) in names.sorted(by: { $0.name.utf16.lexicographicallyPrecedes($1.name.utf16) }) {
    if name.contains("\n") { return false }
    switch Int32(type) {
    case DT_DIR: if !listFiles("\(folder)/\(name)", "\(prefix)\(name)/", &found) { return false }
    case DT_REG: found.append(prefix + name)
    default: return false
    }
  }
  return true
}

/// Set when the system, not the install, was the reason that a file could not be read.
let noResources = UnsafeMutablePointer<Bool>.allocate(capacity: 1)
noResources.initialize(to: false)
func noteResources() {
  if [EMFILE, ENFILE, ENOMEM, EAGAIN, EIO, EINTR].contains(errno) { noResources.pointee = true }
}

/// The whole file, or nil when it cannot be read.
func contents(_ path: String) -> Data? {
  let fd = open(path, O_RDONLY | O_NOFOLLOW)
  guard fd >= 0 else {
    noteResources()
    return nil
  }
  defer { close(fd) }
  var info = stat()
  guard fstat(fd, &info) == 0 else { return nil }
  // One byte more, so the last read says that the file ended.
  var data = Data(count: Int(info.st_size) + 1)
  var length = 0
  while true {
    if length == data.count { data.count += 1 << 16 }
    let count = data.withUnsafeMutableBytes { read(fd, $0.baseAddress! + length, $0.count - length) }
    if count < 0 {
      noteResources()
      return nil
    }
    if count == 0 { break }
    length += count
  }
  data.count = length
  return data
}

func bigEndian(_ number: Int) -> Data { withUnsafeBytes(of: UInt32(number).bigEndian) { Data($0) } }

let digestLength = Int(CC_SHA256_DIGEST_LENGTH)
let node = "bin/node"

/// What the loader can load, made of the very bytes whose digest is the compiled one; nil when they are not.
func checkedArchive() -> Data? {
  var found: [String] = []
  guard listFiles(Config.app, "", &found) else { return nil }
  // macOS checks the signature of node while it runs, and the helper that it is the right one.
  let files = found.filter { $0 != node }
  let count = files.count
  let bodies = UnsafeMutablePointer<Data?>.allocate(capacity: count)
  bodies.initialize(repeating: nil, count: count)
  let digests = UnsafeMutablePointer<UInt8>.allocate(capacity: count * digestLength)
  DispatchQueue.concurrentPerform(iterations: count) { i in
    guard let data = contents("\(Config.app)/\(files[i])") else { return }
    data.withUnsafeBytes { _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), digests + i * digestLength) }
    bodies[i] = data
  }
  var context = CC_SHA256_CTX()
  CC_SHA256_Init(&context)
  for (i, file) in files.enumerated() {
    guard bodies[i] != nil else { return nil }
    let name = Array(file.utf8) + [0]
    CC_SHA256_Update(&context, name, CC_LONG(name.count))
    CC_SHA256_Update(&context, digests + i * digestLength, CC_LONG(digestLength))
  }
  var total = [UInt8](repeating: 0, count: digestLength)
  CC_SHA256_Final(&total, &context)
  guard hex(total) == Config.digest else { return nil }

  let loadable = files.indices.filter { i in [".js", ".cjs", ".mjs", ".json"].contains { files[i].hasSuffix($0) } }
  let list = Data(([Config.app] + loadable.map { "\(bodies[$0]!.count) \(files[$0])" }).joined(separator: "\n").utf8)
  var archive = bigEndian(list.count) + list
  archive.reserveCapacity(archive.count + loadable.reduce(0) { $0 + bodies[$1]!.count })
  for i in loadable { archive.append(bodies[i]!) }
  return archive
}

// The master key: 32 random bytes in a Keychain item that belongs to this program.

let keyItem: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: Config.service, kSecAttrAccount: "vault-key"]
let keyLength = 32

/// The bytes are nil when macOS refuses them or they are not a key.
func readMaster() -> (status: OSStatus, bytes: Data?) {
  var found: CFTypeRef?
  let query = keyItem.merging([kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne]) { $1 }
  let status = SecItemCopyMatching(query as CFDictionary, &found)
  let bytes = found as? Data
  return (status, status == errSecSuccess && bytes?.count == keyLength ? bytes : nil)
}

/// The letters of launcher/loader.mjs.
func stateOf(_ master: (status: OSStatus, bytes: Data?)) -> String {
  if master.bytes != nil { return "1" }
  switch master.status {
  case errSecItemNotFound: return "0"
  case errSecInteractionNotAllowed, errSecInteractionRequired, errSecAuthFailed, errSecUserCanceled: return "L"
  default: return "B"
  }
}

/// Exit codes that src/services/vault-service.ts knows.
let done: Int32 = 0
let keyExists: Int32 = 10
let refused: Int32 = 11
let notStored: Int32 = 12

func createMaster() -> Int32 {
  var bytes = Data(count: keyLength)
  guard bytes.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, keyLength, $0.baseAddress!) }) == errSecSuccess else { return notStored }
  let status = SecItemAdd(keyItem.merging([kSecValueData: bytes, kSecAttrLabel: "zks vault key"]) { $1 } as CFDictionary, nil)
  if status == errSecDuplicateItem { return keyExists }
  guard status == errSecSuccess else { return notStored }
  if readMaster().bytes == bytes { return done }
  SecItemDelete(keyItem as CFDictionary)
  return notStored
}

/// The only place where macOS may ask the person. It worked when the key can be read again without asking.
func unlockMaster() -> Int32 {
  SecKeychainSetUserInteractionAllowed(true)
  _ = readMaster()
  SecKeychainSetUserInteractionAllowed(false)
  return readMaster().bytes == nil ? refused : done
}

// The helper

let helperAction = "--zks-vault-helper"
let archivePipe: Int32 = 3
let readyPipe: Int32 = 4
/// Nothing of the start waits longer.
let startSeconds: UInt32 = 30

/// Serves the launcher in process pid. It writes nothing for anybody else and always ends. When macOS cannot enforce
/// which program the launcher becomes, that program gets the app and no key.
func help(_ pid: pid_t, _ version: Int32, enforced: Bool) -> Never {
  alarm(startSeconds)
  // Its parent must be a launcher of this build, and must have been one already when it made this process: a program
  // that starts the helper by itself and then becomes the launcher does not pass.
  guard let me = identity(getpid()), let parent = identity(getppid()), parent.codeHash == me.codeHash, parent.version == me.parentVersion,
    let launcher = identity(pid), launcher.codeHash == me.codeHash, launcher.version == version
  else { exit(1) }
  var ready: UInt8 = 1
  guard write(readyPipe, &ready, 1) == 1 else { exit(1) }
  close(readyPipe)

  func send(_ data: Data) {
    var sent = 0
    while sent < data.count {
      let count = data.withUnsafeBytes { write(archivePipe, $0.baseAddress! + sent, data.count - sent) }
      if count <= 0 { exit(1) }
      sent += count
    }
  }
  guard let archive = checkedArchive() else {
    // Without a word the loader says that the files could not be checked.
    if !noResources.pointee { send(Data("R".utf8)) }
    exit(1)
  }
  let master = readMaster()
  let state = enforced ? stateOf(master) : master.status == errSecItemNotFound ? "N" : "V"
  let key = enforced ? master.bytes : nil

  // The first program after the launcher is the node of this app, or the helper ends.
  var unreadable = 0
  while true {
    if let seen = identity(pid) {
      if seen.version != version {
        guard hex(seen.codeHash) == Config.node else { exit(1) }
        break
      }
      unreadable = 0
    } else {
      // For an instant while it changes program, or for good because it was killed.
      unreadable += 1
      if unreadable > 1_000 || kill(pid, 0) != 0 { exit(1) }
    }
    usleep(1_000)
  }
  send(Data(state.utf8) + (key ?? Data(count: keyLength)) + bigEndian(archive.count) + archive)
  exit(0)
}

/// Starts the helper with the writing end of a pipe and returns the reading end once it is ready; nil when it fails.
func startHelper(enforced: Bool) -> Int32? {
  guard let me = identity(getpid()) else { return nil }
  // Away from the standard descriptors, which the caller may have closed, and from the numbers the helper uses.
  func makePipe() -> (reader: Int32, writer: Int32)? {
    var ends: [Int32] = [0, 0]
    guard pipe(&ends) == 0 else { return nil }
    let moved = ends.map { fcntl($0, F_DUPFD_CLOEXEC, 10) }
    ends.forEach { close($0) }
    return moved.contains(-1) ? nil : (moved[0], moved[1])
  }
  guard let archive = makePipe(), let ready = makePipe() else { return nil }
  var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
  var size = UInt32(path.count)
  guard _NSGetExecutablePath(&path, &size) == 0 else { return nil }
  let arguments = [strdup("zks"), strdup(helperAction), strdup("\(getpid())"), strdup("\(me.version)"), strdup(enforced ? "enforced" : "open"), nil]
  var actions: posix_spawn_file_actions_t?
  posix_spawn_file_actions_init(&actions)
  for fd: Int32 in 0...2 { posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) }
  posix_spawn_file_actions_adddup2(&actions, archive.writer, archivePipe)
  posix_spawn_file_actions_adddup2(&actions, ready.writer, readyPipe)
  var attributes: posix_spawnattr_t?
  posix_spawnattr_init(&attributes)
  posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
  var every = sigset_t()
  sigfillset(&every)
  posix_spawnattr_setsigdefault(&attributes, &every)
  var none = sigset_t()
  sigemptyset(&none)
  posix_spawnattr_setsigmask(&attributes, &none)
  // The Keychain of the person zks was installed for, whatever the caller says.
  let onlyHome: [UnsafeMutablePointer<CChar>?] = [strdup("HOME=\(Config.home)"), nil]

  // A child in between starts it and ends, so the helper is not left to node, which would never collect it.
  signal(SIGCHLD, SIG_DFL)
  let between = forkProcess()
  if between == 0 {
    var helper: pid_t = 0
    guard posix_spawn(&helper, path, &actions, &attributes, arguments, onlyHome) == 0 else { _exit(1) }
    // The file of the launcher may have been replaced: what counts is the program that runs.
    var waiting = pollfd(fd: ready.reader, events: Int16(POLLIN), revents: 0)
    var byte: UInt8 = 0
    close(ready.writer)
    if identity(helper)?.codeHash == me.codeHash, poll(&waiting, 1, Int32(startSeconds) * 1_000) == 1, read(ready.reader, &byte, 1) == 1 { _exit(0) }
    kill(helper, SIGKILL)
    _exit(1)
  }
  guard between > 0 else { return nil }
  var status: Int32 = 1
  while waitpid(between, &status, 0) < 0 && errno == EINTR {}
  close(archive.writer)
  close(ready.reader)
  close(ready.writer)
  guard status == 0 else { return nil }
  _ = fcntl(archive.reader, F_SETFD, 0)
  return archive.reader
}

// Start

var noCore = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &noCore)

let given = CommandLine.arguments
if given.count == 5, given[1] == helperAction, let pid = pid_t(given[2]), let version = Int32(given[3]) {
  SecKeychainSetUserInteractionAllowed(false)
  help(pid, version, enforced: given[4] == "enforced")
}
if given.count == 2, given[1] == "--zks-vault-create" || given[1] == "--zks-vault-unlock" {
  setenv("HOME", Config.home, 1)
  SecKeychainSetUserInteractionAllowed(false)
  exit(given[1] == "--zks-vault-create" ? createMaster() : unlockMaster())
}

var becomeNode = onlyNode()
guard let reader = startHelper(enforced: becomeNode != nil) else {
  notChecked()
}
let caller = ProcessInfo.processInfo.environment
let session = caller["PI_SESSION_ID"] ?? ""
let environment = [
  "HOME=\(Config.home)", "USER=\(Config.user)", "LOGNAME=\(Config.user)", "LANG=en_US.UTF-8", "PATH=\(Config.path)",
  "ZKS_AGENT_LABEL=\(session.isEmpty ? caller["AI_AGENT"] ?? "" : "pi:\(session)")", "ZKS_ARCHIVE_FD=\(reader)",
]
var arguments: [UnsafeMutablePointer<CChar>?] = [
  "\(Config.app)/\(node)", "--disable-warning=ExperimentalWarning", "--disable-sigusr1", "--input-type=module", "-e", Config.loader, "--",
].map { strdup($0) }
// As they came: an argument that is not UTF-8 must not change.
for i in 1..<max(1, Int(CommandLine.argc)) { arguments.append(CommandLine.unsafeArgv[i]) }
arguments.append(nil)
var variables: [UnsafeMutablePointer<CChar>?] = environment.map { strdup($0) }
variables.append(nil)
var failure: Int32
if becomeNode != nil {
  failure = posix_spawn(nil, "\(Config.app)/\(node)", nil, &becomeNode, arguments, variables)
} else {
  execve("\(Config.app)/\(node)", arguments, variables)
  failure = errno
}
if [ENOENT, EACCES, ENOEXEC, ENOTDIR, ELOOP].contains(failure) { modified() }
notChecked()
