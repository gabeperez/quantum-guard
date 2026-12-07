import Foundation
import Testing
@testable import PQCore

private let catalog = RuleCatalog.bundled()
private var desktopSpec: RuleSpec { catalog.spec("desktop-apps")! }
private var threshold: Int { catalog.spec("browsers")!.chromiumPQMajor! }

/// Minimal 64-bit Mach-O files: load commands for linked dylibs and a `__TEXT,__cstring` section.
enum MachOFixture {
    static func u32(_ v: UInt32) -> [UInt8] { withUnsafeBytes(of: v.littleEndian, Array.init) }
    static func u64(_ v: UInt64) -> [UInt8] { withUnsafeBytes(of: v.littleEndian, Array.init) }
    static func name(_ s: String, _ n: Int) -> [UInt8] { Array(s.utf8) + Array(repeating: 0, count: n - s.utf8.count) }

    static func thin(dylibs: [String] = [], cstring: String? = nil, decoy: String? = nil) -> Data {
        var cmds: [UInt8] = []
        var ncmds: UInt32 = 0
        for lib in dylibs {
            var path = Array(lib.utf8) + [0]
            while (24 + path.count) % 8 != 0 { path.append(0) }
            cmds += u32(0xC) + u32(UInt32(24 + path.count)) + u32(24) + u32(0) + u32(0) + u32(0) + path
            ncmds += 1
        }
        let sectionOffset: UInt32 = 8192
        if let cstring {
            cmds += u32(0x19) + u32(72 + 80) + name("__TEXT", 16) + u64(0) + u64(0) + u64(0) + u64(16384)
                + u32(5) + u32(5) + u32(1) + u32(0)
            cmds += name("__cstring", 16) + name("__TEXT", 16) + u64(0) + u64(UInt64(cstring.utf8.count + 1))
                + u32(sectionOffset) + u32(0) + u32(0) + u32(0) + u32(2) + u32(0) + u32(0) + u32(0)
            ncmds += 1
        }
        var file = u32(0xFEEDFACF) + u32(0x0100000C) + u32(0) + u32(6) + u32(ncmds) + u32(UInt32(cmds.count)) + u32(0) + u32(0) + cmds
        file += Array(repeating: 0, count: 4096 - file.count)
        if let decoy { file += Array(decoy.utf8) }
        file += Array(repeating: 0, count: Int(sectionOffset) - file.count)
        if let cstring { file += Array(cstring.utf8) + [0] }
        return Data(file)
    }

    /// A universal file with one slice, so section offsets are relative to the slice.
    static func fat(_ slice: Data) -> Data {
        func be(_ v: UInt32) -> [UInt8] { withUnsafeBytes(of: v.bigEndian, Array.init) }
        var head = be(0xCAFEBABE) + be(1) + be(0x0100000C) + be(0) + be(16384) + be(UInt32(slice.count)) + be(14)
        head += Array(repeating: 0, count: 16384 - head.count)
        return Data(head) + slice
    }
}

/// Fake app bundles in a temp /Applications.
extension FakeMac {
    @discardableResult
    func bundle(_ name: String, id: String, inHome: Bool = false, executable: Data = Data("#!/bin/sh\n".utf8),
                files: [String: Data] = [:]) throws -> URL {
        let base = inHome ? env.home.appendingPathComponent("Applications") : env.systemPath("/Applications")
        let app = base.appendingPathComponent("\(name).app")
        try plist(app.appendingPathComponent("Contents/Info.plist"), ["CFBundleIdentifier": id, "CFBundleExecutable": name])
        try write(app.appendingPathComponent("Contents/MacOS").appendingPathComponent(name), executable)
        for (path, data) in files { try write(app.appendingPathComponent(path), data) }
        return app
    }

    /// An Electron framework binary that isn't Mach-O, with the user agent string among filler bytes.
    func electron(_ name: String, chrome: String) throws {
        let filler = Data((0..<50_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try bundle(name, id: "com.example.\(name.lowercased())",
                   files: [DesktopApps.electronFramework: filler + Data("Mozilla/5.0 Chrome/\(chrome) Electron/1.0".utf8) + filler])
    }
}

@Suite struct DesktopAppsTests {
    func scan(_ mac: FakeMac) -> [DesktopApp] {
        DesktopApps.scan(env: mac.env, chromiumMajor: MachO.chromiumMajor)
    }

    func audit(_ mac: FakeMac) -> CheckResult {
        let rule = DesktopAppsRule(spec: desktopSpec, chromiumPQMajor: threshold)
        return rule.detect(RuleContext(env: mac.env, state: StateStore(env: mac.env), fresh: false))
    }

    @Test func classifiesEachKindOfApp() throws {
        let mac = try FakeMac()
        try mac.electron("Old", chrome: "130.0.6723.191")
        try mac.electron("New", chrome: "140.0.7339.133")
        try mac.bundle("Meet", id: "us.zoom.xos", files: ["Contents/Frameworks/libssl.3.dylib": Data()])
        try mac.bundle("Native", id: "com.example.native",
                       executable: MachOFixture.thin(dylibs: ["/System/Library/Frameworks/Network.framework/Versions/A/Network"]))
        try mac.bundle("Plain", id: "com.example.plain",
                       executable: MachOFixture.thin(dylibs: ["/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"]))

        let apps = scan(mac)
        #expect(apps.map(\.name) == ["Meet", "Native", "New", "Old"])  // Plain has no signal, so it's left out
        #expect(apps.first { $0.name == "Old" }?.network == .electron(chromiumMajor: 130))
        #expect(apps.first { $0.name == "New" }?.network == .electron(chromiumMajor: 140))
        #expect(apps.first { $0.name == "Meet" }?.network == .appManaged)
        #expect(apps.first { $0.name == "Native" }?.network == .apple)
    }

    @Test func olderChromiumFailsTheCheck() throws {
        let mac = try FakeMac()
        try mac.electron("Old", chrome: "130.0.6723.191")
        try mac.electron("New", chrome: "140.0.7339.133")
        try mac.bundle("Meet", id: "us.zoom.xos", files: ["Contents/Frameworks/libssl.3.dylib": Data()])
        let r = audit(mac)
        #expect(r.status == .notPQ)
        #expect(r.group == .report)
        #expect(r.fix == .none)
        #expect(r.summary == "Not quantum-secure: Old")
        #expect(r.fixNote == "Update Old.")
        #expect(r.details.contains("Old: uses Chromium 130. Chromium \(threshold)+ offers ML-KEM by default."))
        #expect(r.details.contains("New: uses Chromium 140, which offers ML-KEM by default."))
    }

    @Test func appManagedAppsStayNeutral() throws {
        let mac = try FakeMac()
        try mac.electron("New", chrome: "140.0.7339.133")
        try mac.bundle("Meet", id: "us.zoom.xos", files: ["Contents/Frameworks/libssl.3.dylib": Data()])
        try mac.bundle("Other", id: "com.example.other", files: ["Contents/Frameworks/curl64.framework/curl64": Data()])
        let r = audit(mac)
        #expect(r.status == .info)
        #expect(r.summary == "New offers ML-KEM by default. 2 app-managed")
        #expect(r.details.contains("Meet: App-managed network."))
        #expect(r.details.contains("These apps handle their own connections, so macOS settings don't apply. Check with the developer."))
        // Learn more only where the catalog has a page; no button for Other.
        #expect(r.links == [InfoLink(detail: "Meet: App-managed network.", url: desktopSpec.vendorLinks!["us.zoom.xos"]!)])
        #expect(!r.details.joined().contains("unknown"))
        #expect(!r.details.joined().contains("can't tell"))
    }

    @Test func onlyNewElectronAppsIsPostQuantum() throws {
        let mac = try FakeMac()
        try mac.electron("New", chrome: "140.0.7339.133")
        #expect(audit(mac).status == .pq)

        try mac.bundle("Native", id: "com.example.native",
                       executable: MachOFixture.thin(dylibs: ["/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork"]))
        let r = audit(mac)
        #expect(r.status == .info)  // follows the Apple TLS check, which this rule doesn't verify
        #expect(r.details.contains("Linked to Apple's networking, so they follow the Apple TLS setting: Native."))
        #expect(r.links == nil)
    }

    @Test func emptyAndUnreadable() throws {
        let mac = try FakeMac()
        let empty = audit(mac)
        #expect(empty.status == .info)
        #expect(empty.summary == "No apps to check")

        try mac.bundle("Odd", id: "com.example.odd", files: [DesktopApps.electronFramework: Data("no version here".utf8)])
        let r = audit(mac)
        #expect(r.status == .info)
        #expect(r.details == ["Odd: Electron app, Chromium version not found."])
    }

    @Test func browsersAndAppleAppsAreLeftToTheirOwnChecks() throws {
        let mac = try FakeMac()
        try mac.bundle("Google Chrome", id: "com.google.Chrome", files: ["Contents/Frameworks/libssl.dylib": Data()])
        try mac.bundle("Safari", id: "com.apple.Safari",
                       executable: MachOFixture.thin(dylibs: ["/System/Library/Frameworks/Network.framework/Versions/A/Network"]))
        // The same app in /Applications and ~/Applications is listed once.
        try mac.bundle("Meet", id: "us.zoom.xos", files: ["Contents/Frameworks/libssl.dylib": Data()])
        try mac.bundle("Meet", id: "us.zoom.xos", inHome: true, files: ["Contents/Frameworks/libssl.dylib": Data()])
        #expect(scan(mac).map(\.name) == ["Meet"])
    }

    @Test func ownNetworkLibraryNames() {
        for yes in ["libssl.3.dylib", "libssl.dylib", "ssl.1.1.framework", "curl64.framework", "libcurl.4.dylib", "OpenSSL.framework",
                    "libboringssl.dylib", "libnss3.dylib", "Chromium Embedded Framework.framework", "libPocoNetSSL.103.dylib"] {
            #expect(DesktopApps.isOwnNetworkLibrary(yes), "\(yes)")
        }
        for no in ["libcrypto.3.dylib", "Sparkle.framework", "QtNetwork.framework", "libswiftCore.dylib", "Squirrel.framework"] {
            #expect(!DesktopApps.isOwnNetworkLibrary(no), "\(no)")
        }
    }
}

@Suite struct MachOReadingTests {
    func file(_ data: Data) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("pqguard-macho-\(UUID().uuidString.prefix(8))")
        try data.write(to: url)
        return url
    }

    @Test func readsOnlyTheStringSection() throws {
        // A Chrome/ string outside __cstring is ignored when the section can be read.
        let thin = MachOFixture.thin(cstring: "Mozilla/5.0 Chrome/140.0.7339.133 Safari/537.36", decoy: "Chrome/99.0.1.1")
        #expect(MachO.chromiumMajor(try file(thin)) == 140)
        #expect(MachO.chromiumMajor(try file(MachOFixture.fat(thin))) == 140)
    }

    @Test func linkedLibrariesFromLoadCommands() throws {
        let libs = ["/System/Library/Frameworks/Network.framework/Versions/A/Network", "@rpath/Foo.framework/Foo"]
        #expect(MachO.linkedLibraries(try file(MachOFixture.thin(dylibs: libs))) == libs)
        #expect(MachO.linkedLibraries(try file(MachOFixture.fat(MachOFixture.thin(dylibs: libs)))) == libs)
        #expect(MachO.linkedLibraries(try file(Data("#!/bin/sh\n".utf8))).isEmpty)
    }

    @Test func matchAcrossAChunkBoundary() throws {
        var data = Data(repeating: 0x41, count: MachO.chunk - 4)
        data += Data("Chrome/130.0.1.2".utf8) + Data(repeating: 0x41, count: 100)
        #expect(MachO.chromiumMajor(try file(data)) == 130)
        // Small numbers aren't Chromium versions, and "Chrome/" with no version is skipped.
        #expect(MachO.chromiumMajor(try file(Data("Chrome/%s Chrome/1.2 Chrome/12.0 Chrome/131.0".utf8))) == 131)
    }
}

@Suite struct DesktopAppsSafetyTests {
    @Test func reportOnly() throws {
        let rule = DesktopAppsRule(spec: desktopSpec, chromiumPQMajor: threshold)
        let mac = try FakeMac()
        let ctx = RuleContext(env: mac.env, state: StateStore(env: mac.env), fresh: false)
        #expect(throws: PQError.self) { try rule.plan(ctx) }
        #expect(throws: PQError.self) { try rule.undo(ctx) }
    }

    @Test func usesTheBrowserThreshold() throws {
        let rule = try Engine(env: try FakeMac().env).rule("desktop-apps") as? DesktopAppsRule
        #expect(rule?.chromiumPQMajor == threshold)
        #expect(desktopSpec.chromiumPQMajor == nil)  // one threshold, kept on the browsers rule
    }

    /// The scan reads local files only. Its source has no networking API or subprocess.
    @Test func noNetworkCode() throws {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/PQCore/Rules/DesktopAppsRule.swift")
        let text = try String(contentsOf: source, encoding: .utf8)
        for banned in ["URLSession", "URLRequest", "NWConnection", "NWPathMonitor", "import Network", "CFStream", "socket(",
                       "getaddrinfo", "Shell.run", "Process(", "NSWorkspace", "http"] {
            #expect(!text.contains(banned), "\(banned)")
        }
    }

    @Test func vendorLinksAreHTTPS() {
        for (id, url) in desktopSpec.vendorLinks ?? [:] {
            #expect(url.hasPrefix("https://"), "\(id)")
            #expect(URL(string: url) != nil, "\(id)")
        }
    }
}
