import Testing
@testable import PQCore

@Suite struct ProbeDisplayTests {
    func probe(_ host: String, kex: String? = nil, pq: Bool = false, error: String? = nil,
               skipped: String? = nil, unverified: Bool? = nil) -> ProbeResult {
        var p = ProbeResult(host: host, kex: kex, isPQ: pq, error: error, skipped: skipped)
        p.unverified = unverified
        return p
    }

    @Test func postQuantumLabelsNameTheFamily() {
        #expect(probe("a", kex: "mlkem768x25519-sha256", pq: true).resultLabel == "Post-quantum (ML-KEM)")
        #expect(probe("a", kex: "mlkem768nistp256-sha256", pq: true).resultLabel == "Post-quantum (ML-KEM)")
        #expect(probe("a", kex: "sntrup761x25519-sha512", pq: true).resultLabel == "Post-quantum (sntrup761)")
        #expect(probe("a", kex: "sntrup761x25519-sha512@openssh.com", pq: true).resultLabel == "Post-quantum (sntrup761)")
        #expect(probe("a", kex: "mlkem768x25519-sha256", pq: true).outcome == .postQuantum)
        #expect(probe("a", kex: "mlkem768x25519-sha256", pq: true).resultDetail == "Key exchange: mlkem768x25519-sha256")
    }

    @Test func classicalAndUnverified() {
        #expect(probe("a", kex: "curve25519-sha256").resultLabel == "Classical")
        let pqUnverified = probe("a", kex: "mlkem768x25519-sha256", unverified: true)
        #expect(pqUnverified.outcome == .postQuantumUnverified)
        #expect(pqUnverified.resultLabel == "Post-quantum, host key not verified")
        #expect(pqUnverified.resultDetail.contains("mlkem768x25519-sha256"))
        #expect(pqUnverified.symbol != "questionmark.circle")
        let classicalUnverified = probe("a", kex: "curve25519-sha256", unverified: true)
        #expect(classicalUnverified.resultLabel == "Classical, host key not verified")
    }

    @Test func failuresMapToOfflineOrNot() {
        for e in ["Could not resolve the host name", "Timed out", "Connection refused", "No route to host", "Connection failed (exit 255)"] {
            #expect(probe("a", error: e).outcome == .offline, "\(e)")
            #expect(probe("a", error: e).resultLabel == e)
        }
        #expect(probe("a", error: "No shared key exchange method").outcome == .noSharedKex)
        #expect(probe("a", error: "ssh couldn't read the config for this host").outcome == .notTested)
        #expect(probe("a", skipped: "Uses a jump host").outcome == .skipped)
        #expect(probe("a", skipped: "Uses a jump host").resultDetail == "Uses a jump host")
    }

    @Test func groupsSSHAndGitHostsAndCollapsesOffline() {
        let results = [
            probe("github.com", kex: "mlkem768x25519-sha256", pq: true),
            probe("nas", kex: "curve25519-sha256"),
            probe("staging", error: "Timed out"),
            probe("GitLab.com", error: "Could not resolve the host name"),
            probe("build-server", kex: "sntrup761x25519-sha512", pq: true),
        ]
        let g = ProbeGroups(results, gitHosts: ["github.com", "gitlab.com", "bitbucket.org"])
        #expect(g.sshHosts.map(\.host) == ["nas", "build-server"])
        #expect(g.gitHosts.map(\.host) == ["github.com"])
        #expect(g.offline.map(\.host) == ["staging", "GitLab.com"])
        #expect(g.offlineLine == "2 offline hosts")
        #expect(ProbeGroups([probe("x", error: "Timed out")], gitHosts: []).offlineLine == "1 offline host")
        #expect(ProbeGroups([], gitHosts: []).offlineLine == nil)
    }

    @Test func summaryCountsOnlyReachableHosts() {
        let results = [
            probe("github.com", kex: "mlkem768x25519-sha256", pq: true),
            probe("nas", kex: "curve25519-sha256"),
            probe("old", error: "No shared key exchange method"),
            probe("lab", kex: "mlkem768x25519-sha256", unverified: true),
            probe("staging", error: "Timed out"),
            probe("jump", skipped: "Uses a jump host"),
        ]
        let s = ProbeSummary(results)
        #expect(s.reachable == 4)
        #expect(s.quantumSecure == 1)
        #expect(s.text == "1 of 4 reachable hosts quantum-secure")
        #expect(ProbeSummary([probe("a", kex: "mlkem768x25519-sha256", pq: true)]).text == "1 of 1 reachable host quantum-secure")
        #expect(ProbeSummary([probe("a", error: "Timed out")]).text == "No hosts reached")
    }

    @Test func copyHasNoEmDashes() {
        #expect(!ProbeResult.unverifiedNote.contains("\u{2014}"))
    }
}
