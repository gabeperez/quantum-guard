import Foundation

/// Report only: which network stack each installed app uses, read from files inside its bundle.
/// No connections are made. Quantum Guard doesn't change apps.
public final class DesktopAppsRule: PQRule, @unchecked Sendable {
    public let spec: RuleSpec
    /// The browsers rule's Chromium threshold, so both checks judge Chromium the same way.
    let chromiumPQMajor: Int?
    private let lock = NSLock()
    private var chromiumCache: [String: Int?] = [:]

    public init(spec: RuleSpec, chromiumPQMajor: Int?) {
        self.spec = spec
        self.chromiumPQMajor = chromiumPQMajor
    }

    public func detect(_ ctx: RuleContext) -> CheckResult {
        let apps = DesktopApps.scan(env: ctx.env, chromiumMajor: cachedChromiumMajor)
        return DesktopApps.summarize(apps, spec: spec, chromiumPQMajor: chromiumPQMajor)
    }

    /// Reading the framework is the slow part, so it's kept per binary path, size and modification date.
    func cachedChromiumMajor(_ binary: URL) -> Int? {
        let attrs = try? FileManager.default.attributesOfItem(atPath: binary.path)
        let stamp = (attrs?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        let key = "\(binary.path)|\(stamp)|\((attrs?[.size] as? NSNumber)?.int64Value ?? -1)"
        lock.lock()
        if let hit = chromiumCache[key] { lock.unlock(); return hit }
        lock.unlock()
        let major = MachO.chromiumMajor(binary)
        lock.lock(); chromiumCache[key] = major; lock.unlock()
        return major
    }

    public func plan(_ ctx: RuleContext) throws -> FixPlan {
        throw PQError.notApplicable("Quantum Guard only checks desktop apps. Update the app or ask its developer.")
    }

    public func apply(_ plan: FixPlan, _ ctx: RuleContext) throws -> AppliedRecord {
        throw PQError.notApplicable("Quantum Guard only checks desktop apps.")
    }

    public func undo(_ ctx: RuleContext) throws -> UndoReport {
        throw PQError.notApplied(spec.title)
    }
}

/// How an app makes its connections, as far as its bundle shows.
public enum AppNetwork: Sendable, Equatable {
    /// Electron, with the Chromium major version found in its framework (nil if not found).
    case electron(chromiumMajor: Int?)
    /// Its main executable links Apple's Network or CFNetwork framework.
    case apple
    /// It bundles its own TLS or HTTP library.
    case appManaged
}

public struct DesktopApp: Sendable, Equatable {
    public var name: String
    public var bundleID: String?
    public var network: AppNetwork
}

public enum DesktopApps {
    static let electronFramework = "Contents/Frameworks/Electron Framework.framework/Electron Framework"

    /// Bundled libraries that mean the app runs its own TLS or HTTP stack.
    static func isOwnNetworkLibrary(_ fileName: String) -> Bool {
        let name = fileName.lowercased()
        if name == "chromium embedded framework.framework" || name.hasPrefix("libcef") { return true }  // bundles BoringSSL
        if name.hasPrefix("libssl") || name.hasPrefix("ssl.") || name.hasPrefix("ssl-") { return true }
        return ["openssl", "boringssl", "curl", "nss3", "wolfssl", "mbedtls", "gnutls", "netssl"].contains { name.contains($0) }
    }

    static let appleNetworkFrameworks = ["/System/Library/Frameworks/Network.framework/", "/System/Library/Frameworks/CFNetwork.framework/"]

    /// Nil when there's no local signal either way; those apps are left out.
    public static func classify(_ app: URL, chromiumMajor: (URL) -> Int?) -> AppNetwork? {
        let fm = FileManager.default
        let electron = app.appendingPathComponent(electronFramework)
        if fm.fileExists(atPath: electron.path) {
            return .electron(chromiumMajor: chromiumMajor(electron.resolvingSymlinksInPath()))
        }
        for dir in ["Contents/Frameworks", "Contents/MacOS", "Contents/Libraries"] {
            let items = (try? fm.contentsOfDirectory(atPath: app.appendingPathComponent(dir).path)) ?? []
            if items.contains(where: isOwnNetworkLibrary) { return .appManaged }
        }
        let info = Prefs.plistDictionary(at: app.appendingPathComponent("Contents/Info.plist"))
        if let exe = info?["CFBundleExecutable"] as? String {
            let libs = MachO.linkedLibraries(app.appendingPathComponent("Contents/MacOS").appendingPathComponent(exe))
            if libs.contains(where: { lib in appleNetworkFrameworks.contains { lib.hasPrefix($0) } }) { return .apple }
        }
        return nil
    }

    /// Browsers have their own check, and Apple's apps follow the Apple TLS check.
    static func isCoveredElsewhere(bundle: String, bundleID: String?) -> Bool {
        if let id = bundleID, id.hasPrefix("com.apple.") || id.hasPrefix("com.google.Chrome") { return true }
        return BrowserChecks.chromiumApps.contains { $0.bundle == bundle }
            || BrowserChecks.firefoxBundles.contains(bundle)
            || BrowserChecks.uncheckedApps.contains { $0.1 == bundle }
    }

    /// App bundles in /Applications and ~/Applications, and one folder down (for example /Applications/Utilities).
    static func appBundles(env: PQEnvironment) -> [URL] {
        let fm = FileManager.default
        var out: [URL] = []
        for root in [env.systemPath("/Applications"), env.home.appendingPathComponent("Applications")] {
            for item in ((try? fm.contentsOfDirectory(atPath: root.path)) ?? []).sorted() where !item.hasPrefix(".") {
                let url = root.appendingPathComponent(item)
                if item.hasSuffix(".app") { out.append(url); continue }
                for sub in ((try? fm.contentsOfDirectory(atPath: url.path)) ?? []).sorted() where sub.hasSuffix(".app") {
                    out.append(url.appendingPathComponent(sub))
                }
            }
        }
        return out
    }

    public static func scan(env: PQEnvironment, chromiumMajor: (URL) -> Int?) -> [DesktopApp] {
        var seen = Set<String>()
        var apps: [DesktopApp] = []
        for url in appBundles(env: env) {
            let bundleID = Prefs.plistDictionary(at: url.appendingPathComponent("Contents/Info.plist"))?["CFBundleIdentifier"] as? String
            let bundle = url.lastPathComponent
            guard !isCoveredElsewhere(bundle: bundle, bundleID: bundleID),
                  seen.insert(bundleID ?? bundle).inserted,
                  let network = classify(url, chromiumMajor: chromiumMajor) else { continue }
            apps.append(DesktopApp(name: String(bundle.dropLast(4)), bundleID: bundleID, network: network))
        }
        return apps.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    public static func summarize(_ apps: [DesktopApp], spec: RuleSpec, chromiumPQMajor: Int?) -> CheckResult {
        var r = CheckResult(id: spec.id, title: spec.title, group: spec.group, status: .info, summary: "")
        guard !apps.isEmpty else {
            r.summary = "No apps to check"
            r.details = ["Looked for Electron apps and apps with their own or Apple's networking in /Applications and ~/Applications."]
            return r
        }
        var electronPQ: [String] = [], old: [String] = [], unread: [String] = [], apple: [String] = []
        var managed: [DesktopApp] = []
        var lines: [String] = []
        for app in apps {
            switch app.network {
            case .electron(let major?) where chromiumPQMajor.map({ major >= $0 }) == true:
                electronPQ.append(app.name)
                lines.append("\(app.name): uses Chromium \(major), which offers ML-KEM by default.")
            case .electron(let major?) where chromiumPQMajor != nil:
                old.append(app.name)
                lines.append("\(app.name): uses Chromium \(major). Chromium \(chromiumPQMajor!)+ offers ML-KEM by default.")
            case .electron(let major):
                unread.append(app.name)
                lines.append(major.map { "\(app.name): uses Chromium \($0)." } ?? "\(app.name): Electron app, Chromium version not found.")
            case .apple:
                apple.append(app.name)
            case .appManaged:
                managed.append(app)
            }
        }
        if !apple.isEmpty {
            lines.append("Linked to Apple's networking, so they follow the Apple TLS setting: \(apple.joined(separator: ", ")).")
        }
        var links: [InfoLink] = []
        for app in managed {
            let line = "\(app.name): App-managed network."
            lines.append(line)
            if let id = app.bundleID, let url = spec.vendorLinks?[id] { links.append(InfoLink(detail: line, url: url)) }
        }
        if !managed.isEmpty {
            lines.append(managed.count == 1
                ? "This app handles its own connections, so macOS settings don't apply. Check with the developer."
                : "These apps handle their own connections, so macOS settings don't apply. Check with the developer.")
        }
        r.details = lines
        if !links.isEmpty { r.links = links }

        if !old.isEmpty {
            r.status = .notPQ
            r.summary = "Not quantum-secure: \(old.joined(separator: ", "))"
            r.fixNote = "Update \(old.joined(separator: ", "))."
            return r
        }
        // Green only when every listed app is Electron on a new enough Chromium; the rest stays neutral.
        r.status = !electronPQ.isEmpty && electronPQ.count == apps.count ? .pq : .info
        var parts: [String] = []
        if !electronPQ.isEmpty {
            parts.append(electronPQ.count == 1 ? "\(electronPQ[0]) offers ML-KEM by default" : "\(electronPQ.count) Electron apps offer ML-KEM by default")
        }
        if !apple.isEmpty { parts.append("\(apple.count) on Apple networking") }
        if !managed.isEmpty { parts.append("\(managed.count) app-managed") }
        if !unread.isEmpty { parts.append("\(unread.count) not checked") }
        r.summary = parts.joined(separator: ". ")
        return r
    }
}

/// Reads only Mach-O headers and one section, never the whole binary.
enum MachO {
    static let chunk = 1 << 20

    /// The slice for this Mac's architecture, else the first one: its file offset and length.
    static func slice(_ h: FileHandle) -> (offset: UInt64, length: UInt64?)? {
        guard let head = read(h, at: 0, count: 8), head.count == 8 else { return nil }
        let magicBE = head.be32(0)
        guard magicBE == 0xCAFEBABE || magicBE == 0xCAFEBABF else { return (0, nil) }
        let is64 = magicBE == 0xCAFEBABF
        let count = Int(head.be32(4))
        guard count > 0, count < 32 else { return nil }  // 0xCAFEBABE is also a Java class file
        let entry = is64 ? 32 : 20
        guard let table = read(h, at: 8, count: count * entry), table.count == count * entry else { return nil }
        #if arch(arm64)
        let wanted: UInt32 = 0x0100000C
        #else
        let wanted: UInt32 = 0x01000007
        #endif
        var slices: [(cpu: UInt32, offset: UInt64, size: UInt64)] = []
        for i in 0..<count {
            let b = i * entry
            if is64 {
                slices.append((table.be32(b), table.be64(b + 8), table.be64(b + 16)))
            } else {
                slices.append((table.be32(b), UInt64(table.be32(b + 8)), UInt64(table.be32(b + 12))))
            }
        }
        let pick = slices.first { $0.cpu == wanted } ?? slices[0]
        return (pick.offset, pick.size)
    }

    /// The load commands of a 64-bit Mach-O slice.
    static func loadCommands(_ h: FileHandle, slice: UInt64) -> Data? {
        guard let header = read(h, at: slice, count: 32), header.count == 32, header.le32(0) == 0xFEEDFACF else { return nil }
        let size = Int(header.le32(20))
        guard size > 0, size < 16 << 20, let cmds = read(h, at: slice + 32, count: size), cmds.count == size else { return nil }
        return cmds
    }

    static func eachCommand(_ cmds: Data, _ body: (_ cmd: UInt32, _ at: Int, _ size: Int) -> Void) {
        var at = 0
        while at + 8 <= cmds.count {
            let cmd = cmds.le32(at), size = Int(cmds.le32(at + 4))
            guard size >= 8, at + size <= cmds.count else { return }
            body(cmd, at, size)
            at += size
        }
    }

    /// Install names of the dylibs and frameworks the binary loads.
    static func linkedLibraries(_ url: URL) -> [String] {
        guard let h = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? h.close() }
        guard let s = slice(h), let cmds = loadCommands(h, slice: s.offset) else { return [] }
        // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
        let dylibCommands: Set<UInt32> = [0xC, 0x8000_0018, 0x8000_001F, 0x20, 0x8000_0023]
        var out: [String] = []
        eachCommand(cmds) { cmd, at, size in
            guard dylibCommands.contains(cmd), size >= 24 else { return }
            let nameOffset = Int(cmds.le32(at + 8))
            guard nameOffset < size else { return }
            let bytes = cmds[(cmds.startIndex + at + nameOffset)..<(cmds.startIndex + at + size)].prefix { $0 != 0 }
            out.append(String(decoding: bytes, as: UTF8.self))
        }
        return out
    }

    /// File range of `__TEXT,__cstring`, where Chromium keeps its user agent string.
    static func cstringSection(_ h: FileHandle) -> (offset: UInt64, length: UInt64)? {
        guard let s = slice(h), let cmds = loadCommands(h, slice: s.offset) else { return nil }
        var found: (UInt64, UInt64)?
        eachCommand(cmds) { cmd, at, size in
            guard found == nil, cmd == 0x19, size >= 72 else { return }  // LC_SEGMENT_64
            let nsects = Int(cmds.le32(at + 64))
            for i in 0..<nsects {
                let sect = at + 72 + i * 80
                guard sect + 80 <= at + size else { return }
                if cmds.cString(sect, 16) == "__cstring", cmds.cString(sect + 16, 16) == "__TEXT" {
                    found = (s.offset + UInt64(cmds.le32(sect + 48)), cmds.le64(sect + 40))
                    return
                }
            }
        }
        return found
    }

    /// The Chromium major version in a framework binary, from its `Chrome/<major>.` user agent string.
    /// Reads the string section when the binary is Mach-O, otherwise the file, in 1 MB chunks.
    static func chromiumMajor(_ url: URL) -> Int? {
        guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        if let section = cstringSection(h), let m = scanForChrome(h, from: section.offset, length: section.length) { return m }
        let size = (try? h.seekToEnd()) ?? 0
        return scanForChrome(h, from: 0, length: size)
    }

    static func scanForChrome(_ h: FileHandle, from start: UInt64, length: UInt64) -> Int? {
        let needle = Array("Chrome/".utf8)
        let overlap = 24  // so a match split across two chunks is still seen whole
        var offset = start
        let end = start + length
        while offset < end {
            let count = Int(min(UInt64(chunk + overlap), end - offset))
            guard let data = read(h, at: offset, count: count), !data.isEmpty else { return nil }
            if let m = firstChromeMajor(in: data, needle: needle) { return m }
            if offset + UInt64(count) >= end { break }
            offset += UInt64(chunk)
        }
        return nil
    }

    static func firstChromeMajor(in data: Data, needle: [UInt8]) -> Int? {
        data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) -> Int? in
            guard let base = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let n = buf.count
            var i = 0
            while i + needle.count < n {
                guard let hit = memchr(base + i, Int32(needle[0]), n - i - needle.count) else { return nil }
                let p = UnsafeRawPointer(base).distance(to: hit)
                if memcmp(base + p, needle, needle.count) == 0 {
                    var j = p + needle.count, digits = 0, value = 0
                    while j < n, base[j] >= 48, base[j] <= 57, digits < 4 {
                        value = value * 10 + Int(base[j] - 48); j += 1; digits += 1
                    }
                    if digits >= 2, j < n, base[j] == 46, let m = BrowserChecks.chromiumMajor(fromBundleVersion: String(value)) { return m }
                }
                i = p + 1
            }
            return nil
        }
    }

    static func read(_ h: FileHandle, at offset: UInt64, count: Int) -> Data? {
        do {
            try h.seek(toOffset: offset)
            return try h.read(upToCount: count)
        } catch { return nil }
    }
}

private extension Data {
    func le32(_ i: Int) -> UInt32 { self[startIndex + i ..< startIndex + i + 4].reversed().reduce(0) { $0 << 8 | UInt32($1) } }
    func le64(_ i: Int) -> UInt64 { self[startIndex + i ..< startIndex + i + 8].reversed().reduce(0) { $0 << 8 | UInt64($1) } }
    func be32(_ i: Int) -> UInt32 { self[startIndex + i ..< startIndex + i + 4].reduce(0) { $0 << 8 | UInt32($1) } }
    func be64(_ i: Int) -> UInt64 { self[startIndex + i ..< startIndex + i + 8].reduce(0) { $0 << 8 | UInt64($1) } }
    func cString(_ i: Int, _ max: Int) -> String {
        String(decoding: self[startIndex + i ..< startIndex + i + max].prefix { $0 != 0 }, as: UTF8.self)
    }
}
