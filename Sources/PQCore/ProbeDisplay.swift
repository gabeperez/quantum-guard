import Foundation

/// How a connection-test result is shown: plain words instead of algorithm strings.
public extension ProbeResult {
    enum Outcome: Equatable, Sendable {
        case postQuantum
        /// Post-quantum key exchange, but the host key wasn't found in known_hosts (or didn't match).
        case postQuantumUnverified
        case classical
        case classicalUnverified
        /// The server answered but shares no key exchange method with this Mac's ssh.
        case noSharedKex
        /// Couldn't resolve, timed out, refused, or otherwise never got as far as key exchange.
        case offline
        /// Not contacted on purpose (jump host or proxy command).
        case skipped
        /// ssh couldn't build a connection from the config, so nothing was tested.
        case notTested
    }

    /// The error strings `SSHInspector.probe` sets.
    enum Failure {
        public static let unresolved = "Could not resolve the host name"
        public static let timedOut = "Timed out"
        public static let refused = "Connection refused"
        public static let noSharedKex = "No shared key exchange method"
        public static let noRoute = "No route to host"
        public static let failedPrefix = "Connection failed"
    }

    /// "ML-KEM" or "sntrup761" for a post-quantum key exchange name, nil for anything else.
    static func pqFamily(_ kex: String) -> String? {
        let k = kex.lowercased()
        if k.hasPrefix("mlkem") { return "ML-KEM" }
        if k.hasPrefix("sntrup761") { return "sntrup761" }
        return nil
    }

    var outcome: Outcome {
        if skipped != nil { return .skipped }
        if let kex {
            let verified = unverified != true
            // A verified result was already matched against the rule's post-quantum list.
            if verified { return isPQ ? .postQuantum : .classical }
            return Self.pqFamily(kex) != nil ? .postQuantumUnverified : .classicalUnverified
        }
        guard let error else { return .offline }
        if error == Failure.noSharedKex { return .noSharedKex }
        let offline = [Failure.unresolved, Failure.timedOut, Failure.refused, Failure.noRoute]
        if offline.contains(error) || error.hasPrefix(Failure.failedPrefix) { return .offline }
        return .notTested
    }

    /// Reached the server and got an answer about key exchange.
    var isReachable: Bool {
        switch outcome {
        case .postQuantum, .postQuantumUnverified, .classical, .classicalUnverified, .noSharedKex: return true
        case .offline, .skipped, .notTested: return false
        }
    }

    /// Short words shown next to the host.
    var resultLabel: String {
        switch outcome {
        case .postQuantum: return kex.flatMap(Self.pqFamily).map { "Post-quantum (\($0))" } ?? "Post-quantum"
        case .postQuantumUnverified: return "Post-quantum, host key not verified"
        case .classical: return "Classical"
        case .classicalUnverified: return "Classical, host key not verified"
        case .noSharedKex: return "No shared key exchange"
        case .offline: return error ?? "Couldn't connect"
        case .skipped: return "Skipped"
        case .notTested: return "Couldn't test"
        }
    }

    /// The full detail for a tooltip: the algorithm name, or the whole reason.
    var resultDetail: String {
        if let kex {
            let base = "Key exchange: \(kex)"
            return unverified == true ? base + ". Host key not found in known_hosts." : base
        }
        return skipped ?? error ?? resultLabel
    }

    /// One plain line for results marked "host key not verified".
    static let unverifiedNote = "Not verified: the server's host key isn't in your known_hosts file (or doesn't match), so the test can't confirm it reached the real server. The test never adds keys there. To verify, connect once with ssh and check the key. Until then the host doesn't count as quantum-secure."
}

/// Connection-test results split for display.
public struct ProbeGroups: Equatable, Sendable {
    /// Hosts from the user's SSH config.
    public var sshHosts: [ProbeResult]
    /// The built-in public git hosts (github.com, gitlab.com, bitbucket.org).
    public var gitHosts: [ProbeResult]
    /// Unreachable hosts from either group, shown collapsed.
    public var offline: [ProbeResult]

    public init(_ results: [ProbeResult], gitHosts names: [String]) {
        let git = Set(names.map { $0.lowercased() })
        let online = results.filter { $0.outcome != .offline }
        sshHosts = online.filter { !git.contains($0.host.lowercased()) }
        gitHosts = online.filter { git.contains($0.host.lowercased()) }
        offline = results.filter { $0.outcome == .offline }
    }

    /// "3 offline hosts", or nil when there are none.
    public var offlineLine: String? {
        offline.isEmpty ? nil : "\(offline.count) offline host\(offline.count == 1 ? "" : "s")"
    }
}

/// The counts behind the one-line summary. Offline and skipped hosts aren't counted.
public struct ProbeSummary: Equatable, Sendable {
    public var reachable: Int
    public var quantumSecure: Int

    public init(_ results: [ProbeResult]) {
        let reached = results.filter(\.isReachable)
        reachable = reached.count
        quantumSecure = reached.filter { $0.outcome == .postQuantum }.count
    }

    public var text: String {
        if reachable == 0 { return "No hosts reached" }
        return "\(quantumSecure) of \(reachable) reachable host\(reachable == 1 ? "" : "s") quantum-secure"
    }
}
