import Foundation

/// Encapsulates all `.preview` demo fixtures, scenario transitions, telemetry simulation,
/// and simulated mutations so `VpnStore` stays focused on coordination.
public enum PreviewScenarioEngine {
    public struct PreviewLogNotice: Sendable {
        public let kind: EventKind
        public let title: String
        public let detail: String
        public let tone: SemanticTone
    }

    // MARK: - Default Fixtures

    public static func defaultIdentity() -> LocalIdentity {
        LocalIdentity(
            hostname: "macbook-demo.mesh",
            shortId: "7a91c4e2",
            nodeIdHex: "7a91c4e20811000000000000000000000000000000000000000000000000000000000000000000000000000000003e1b",
            ipv6: "fd00:7a91:c4e2:0811::3e1b",
            ipv4: "100.64.0.1",
            defaultShareUri: "ncmesh://priv_7a91c4e2k9x0...@mesh.normacore.dev:443?tcp=mesh.normacore.dev:443#macbook-demo"
        )
    }

    public static func defaultPeers() -> [PeerItem] {
        [
            PeerItem(
                id: "studio-mac",
                nodeIdHex: "3f19b0d44410000000000000000000000000000000000000000000000000000000000000000000000000000000009a02",
                slug: "studio-mac",
                name: "studio-mac.mesh",
                shortId: "3f19b0d4",
                ipv6: "fd00:3f19:b0d4:4410::9a02",
                ipv4: "100.64.12.4",
                role: "Initiator",
                floor: 42,
                canExit: true,
                status: .connected,
                transport: "Direct UDP",
                endpoint: "192.168.1.18:51820",
                rttMs: 4,
                rttMinMs: 3,
                rttAvgMs: 4.0,
                rttMaxMs: 5,
                jitterMs: 0.2,
                lossPct: 0.0,
                lossBp: 0,
                rxMbps: 8.6,
                txMbps: 2.1,
                rxBytes: 882_410_240,
                txBytes: 214_620_160,
                rxRawBytes: 882_410_240,
                rxPackets: 748_120,
                txPackets: 194_310,
                rxMessages: 748_120,
                sessionUptimeSec: 8078,
                lastRxAgeSec: 0,
                lastTxAgeSec: 0,
                lastRecordSeq: 748_120,
                lastRecordNum: 748_120,
                migrationsTotal: 1,
                rekeysTotal: 67,
                reconnectsTotal: 1,
                hopCount: 0,
                clientTransport: "direct",
                spoofDrops: 0,
                txDrops: 0,
                nonIpDrops: 0,
                historyRtt: [4.2, 3.9, 4.1, 4.0, 4.3, 3.8, 4.0, 4.1, 3.9, 4.0, 4.2, 4.0, 3.9, 4.1, 4.0, 4.0, 3.8, 4.1, 4.0, 4.0],
                historyMbps: [6.4, 7.1, 8.2, 9.0, 7.8, 8.4, 8.9, 9.2, 8.1, 8.5, 8.8, 7.9, 8.6, 9.1, 8.4, 8.3, 8.7, 8.5, 8.8, 8.6],
                hops: [
                    HopNode(id: "you", label: "You", subtitle: "en0 · UDP", kind: .endpoint),
                    HopNode(id: "studio", label: "studio-mac", subtitle: "Direct UDP", kind: .endpoint)
                ],
                edges: [
                    HopEdge(id: "e0", label: "Direct UDP", rttText: "4 ms", tone: .ok)
                ],
                candidates: [
                    PathCandidate(id: "c0", path: "Direct UDP (192.168.1.18:51820)", rttMs: 4, lossPct: 0.0, scoreMs: 4.0, isActive: true),
                    PathCandidate(id: "c1", path: "relay-fra (a1b2c3d4 · UDP)", rttMs: 22, lossPct: 0.0, scoreMs: 22.0, isActive: false)
                ],
                note: "Direct UDP beat relay-fra by 18 ms (> 8 ms + 15% hysteresis)."
            ),
            PeerItem(
                id: "prod-eu-1",
                nodeIdHex: "9c04e8127b010000000000000000000000000000000000000000000000000000000000000000000000000000000011c8",
                slug: "prod-eu-1",
                name: "prod-eu-1.mesh",
                shortId: "9c04e812",
                ipv6: "fd00:9c04:e812:7b01::11c8",
                ipv4: "100.64.18.9",
                role: "Responder",
                floor: 118,
                canExit: true,
                status: .connected,
                transport: "Relayed · 2 Hops",
                endpoint: "mesh.normacore.dev:443",
                rttMs: 38,
                rttMinMs: 36,
                rttAvgMs: 38.1,
                rttMaxMs: 41,
                jitterMs: 1.1,
                lossPct: 0.2,
                lossBp: 20,
                rxMbps: 4.4,
                txMbps: 1.2,
                rxBytes: 412_890_624,
                txBytes: 129_441_792,
                rxRawBytes: 412_890_624,
                rxPackets: 356_910,
                txPackets: 118_420,
                rxMessages: 356_910,
                sessionUptimeSec: 6942,
                lastRxAgeSec: 0,
                lastTxAgeSec: 1,
                lastRecordSeq: 356_910,
                lastRecordNum: 356_910,
                migrationsTotal: 3,
                rekeysTotal: 58,
                reconnectsTotal: 2,
                hopCount: 2,
                clientTransport: "udp",
                spoofDrops: 0,
                txDrops: 0,
                nonIpDrops: 0,
                historyRtt: [40, 39, 38, 37, 39, 38, 38, 37, 39, 38, 37, 38, 38, 39, 37, 38, 38, 37, 38, 38],
                historyMbps: [3.2, 3.8, 4.1, 4.6, 4.3, 4.0, 4.5, 4.9, 4.2, 4.4, 4.7, 4.1, 4.3, 4.5, 4.4, 4.2, 4.6, 4.5, 4.3, 4.4],
                hops: [
                    HopNode(id: "you", label: "You", subtitle: "utun · UDP", kind: .endpoint),
                    HopNode(id: "fra", label: "relay-fra", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · UDP/443 · 14 ms · 0.0% loss"),
                    HopNode(id: "ams", label: "relay-ams", subtitle: "5d4e3f2a", kind: .relay, detail: "Amsterdam · UDP Trunk · 18 ms · 0.2% loss"),
                    HopNode(id: "prod", label: "prod-eu-1", subtitle: "CGNAT Peer", kind: .endpoint)
                ],
                edges: [
                    HopEdge(id: "e0", label: "UDP", rttText: "14 ms", tone: .primary),
                    HopEdge(id: "e1", label: "Trunk UDP", rttText: "18 ms", tone: .primary),
                    HopEdge(id: "e2", label: "UDP", rttText: "6 ms", tone: .primary)
                ],
                candidates: [
                    PathCandidate(id: "c0", path: "relay-fra → relay-ams (2 hops)", rttMs: 38, lossPct: 0.2, scoreMs: 39.0, isActive: true),
                    PathCandidate(id: "c1", path: "relay-lon (1 hop · lossy)", rttMs: 34, lossPct: 4.0, scoreMs: 54.0, isActive: false),
                    PathCandidate(id: "c2", path: "relay-fra TCP/443 fallback", rttMs: 46, lossPct: 0.0, scoreMs: 46.0, isActive: false)
                ],
                note: "2 clean relays (39.0 ms) beat a 1-hop lossy shortcut (34 ms + 5×4% = 54.0 ms)."
            ),
            PeerItem(
                id: "iphone-field",
                nodeIdHex: "b72a15f00023000000000000000000000000000000000000000000000000000000000000000000000000000000004d7e",
                slug: "iphone-field",
                name: "iphone-field.mesh",
                shortId: "b72a15f0",
                ipv6: "fd00:b72a:15f0:0023::4d7e",
                ipv4: "100.64.24.7",
                role: "Initiator",
                floor: 19,
                canExit: false,
                status: .connected,
                transport: "TCP/443 Bridge",
                endpoint: "edge-us.mesh.normacore.dev:443",
                rttMs: 64,
                rttMinMs: 61,
                rttAvgMs: 64.4,
                rttMaxMs: 69,
                jitterMs: 1.8,
                lossPct: 0.0,
                lossBp: 0,
                rxMbps: 1.2,
                txMbps: 0.5,
                rxBytes: 64_180_224,
                txBytes: 28_910_592,
                rxRawBytes: 64_180_224,
                rxPackets: 58_420,
                txPackets: 27_110,
                rxMessages: 58_420,
                sessionUptimeSec: 2315,
                lastRxAgeSec: 0,
                lastTxAgeSec: 2,
                lastRecordSeq: 58_420,
                lastRecordNum: 58_420,
                migrationsTotal: 2,
                rekeysTotal: 19,
                reconnectsTotal: 3,
                hopCount: 1,
                clientTransport: "tcp",
                spoofDrops: 0,
                txDrops: 0,
                nonIpDrops: 0,
                historyRtt: [68, 66, 65, 64, 67, 63, 64, 65, 64, 66, 63, 64, 65, 64, 63, 65, 64, 64, 63, 64],
                historyMbps: [0.8, 1.0, 1.3, 1.1, 1.2, 1.4, 1.1, 1.0, 1.2, 1.3, 1.2, 1.1, 1.2, 1.3, 1.1, 1.2, 1.2, 1.3, 1.1, 1.2],
                hops: [
                    HopNode(id: "you", label: "You", subtitle: "UDP/443", kind: .endpoint),
                    HopNode(id: "us", label: "relay-us", subtitle: "9f8e7d6c", kind: .relay, detail: "Ashburn · Asymmetric UDP ↔ TCP/443 Bridge"),
                    HopNode(id: "iphone", label: "iphone-field", subtitle: "TCP/443 Only", kind: .endpoint)
                ],
                edges: [
                    HopEdge(id: "e0", label: "UDP", rttText: "12 ms", tone: .primary),
                    HopEdge(id: "e1", label: "TCP/443", rttText: "52 ms", tone: .warn)
                ],
                candidates: [
                    PathCandidate(id: "c0", path: "relay-us (UDP ↔ Peer TCP/443)", rttMs: 64, lossPct: 0.0, scoreMs: 64.0, isActive: true),
                    PathCandidate(id: "c1", path: "Direct UDP", rttMs: nil, lossPct: 100.0, scoreMs: nil, isActive: false)
                ],
                note: "Asymmetric UDP ↔ TCP/443 bridge keeps peer online behind UDP-blocked Wi-Fi."
            ),
            PeerItem(
                id: "mars-lab",
                nodeIdHex: "c188d90199a00000000000000000000000000000000000000000000000000000000000000000000000000000000000f1",
                slug: "mars-lab",
                name: "mars-lab.mesh",
                shortId: "c188d901",
                ipv6: "fd00:c188:d901:99a0::00f1",
                ipv4: "100.64.31.2",
                role: "Initiator",
                floor: 7,
                canExit: false,
                status: .offline,
                transport: "Offline",
                endpoint: nil,
                rttMs: nil,
                rttMinMs: nil,
                rttAvgMs: nil,
                rttMaxMs: nil,
                jitterMs: nil,
                lossPct: nil,
                lossBp: nil,
                rxMbps: 0.0,
                txMbps: 0.0,
                rxBytes: 0,
                txBytes: 0,
                rxRawBytes: 0,
                rxPackets: 0,
                txPackets: 0,
                rxMessages: 0,
                sessionUptimeSec: 0,
                lastRxAgeSec: 842,
                lastTxAgeSec: 845,
                lastRecordSeq: nil,
                lastRecordNum: nil,
                migrationsTotal: 0,
                rekeysTotal: 4,
                reconnectsTotal: 1,
                hopCount: 0,
                clientTransport: nil,
                spoofDrops: 0,
                txDrops: 0,
                nonIpDrops: 0,
                historyRtt: Array(repeating: 0.0, count: 20),
                historyMbps: Array(repeating: 0.0, count: 20),
                hops: [],
                edges: [],
                candidates: [],
                note: "No active route (peer offline — awaiting discovery)."
            )
        ]
    }

    public static func defaultRelays() -> [RelayItem] {
        [
            RelayItem(
                id: "relay-eu-udp",
                address: "mesh.normacore.dev:443",
                proto: .udp,
                scope: "Operator · DNS Pool",
                resolvedIps: "203.0.113.10, 2001:db8::10",
                rttText: "14 ms",
                lossText: "0.0%",
                health: .healthy,
                isPeerScoped: false
            ),
            RelayItem(
                id: "relay-eu-tcp",
                address: "mesh.normacore.dev:443",
                proto: .tcp,
                scope: "Operator · DNS Pool",
                resolvedIps: "203.0.113.10, 2001:db8::10",
                rttText: "19 ms",
                lossText: "0.0%",
                health: .healthy,
                isPeerScoped: false
            ),
            RelayItem(
                id: "relay-us-udp",
                address: "edge-us.mesh.normacore.dev:443",
                proto: .udp,
                scope: "Peer-scoped (iphone-field)",
                resolvedIps: "198.51.100.22",
                rttText: "88 ms",
                lossText: "0.0%",
                health: .healthy,
                isPeerScoped: true
            ),
            RelayItem(
                id: "relay-us-tcp",
                address: "edge-us.mesh.normacore.dev:443",
                proto: .tcp,
                scope: "Peer-scoped (iphone-field)",
                resolvedIps: "198.51.100.22",
                rttText: "94 ms",
                lossText: "0.0%",
                health: .healthy,
                isPeerScoped: true
            )
        ]
    }

    public static func defaultEvents() -> [MeshLogEvent] {
        [
            MeshLogEvent(
                timestamp: "20:05:42",
                kind: .route,
                tone: .ok,
                title: "Direct UDP upgrade confirmed",
                detail: "studio-mac.mesh migrated relay-fra (22 ms) → direct UDP (4 ms)."
            ),
            MeshLogEvent(
                timestamp: "20:04:18",
                kind: .route,
                tone: .primary,
                title: "2-hop federated route selected",
                detail: "prod-eu-1.mesh via relay-fra → relay-ams (score 39.0 ms vs 54.0 ms)."
            ),
            MeshLogEvent(
                timestamp: "20:02:09",
                kind: .security,
                tone: .ok,
                title: "R1 PQ session rekey completed",
                detail: "prod-eu-1.mesh · ML-KEM-768 + ML-DSA-65 · durable floor #118."
            ),
            MeshLogEvent(
                timestamp: "19:59:51",
                kind: .route,
                tone: .warn,
                title: "Asymmetric TCP/443 bridge active",
                detail: "iphone-field.mesh bridged over relay-us (peer UDP blocked)."
            ),
            MeshLogEvent(
                timestamp: "19:55:00",
                kind: .security,
                tone: .ok,
                title: "MeshTunnelExtension online",
                detail: "utun up · fd00::/16 · MTU 1280 · strict src_ip filter active."
            )
        ]
    }

    // MARK: - Scenario Application

    @discardableResult
    public static func applyScenario(
        _ nextScenario: DemoScenario,
        peers: inout [PeerItem],
        relays: inout [RelayItem],
        relayOnly: inout Bool,
        selectedPeerId: inout String?
    ) -> PreviewLogNotice? {
        guard let studioIdx = peers.firstIndex(where: { $0.id == "studio-mac" }),
              let prodIdx = peers.firstIndex(where: { $0.id == "prod-eu-1" }) else {
            return nil
        }

        switch nextScenario {
        case .healthy:
            relayOnly = false
            peers[studioIdx].status = .connected
            peers[studioIdx].transport = "Direct UDP"
            peers[studioIdx].endpoint = "192.168.1.18:51820"
            peers[studioIdx].hopCount = 0
            peers[studioIdx].clientTransport = "direct"
            peers[studioIdx].rttMs = 4
            peers[studioIdx].rttMinMs = 3
            peers[studioIdx].rttAvgMs = 4.0
            peers[studioIdx].rttMaxMs = 5
            peers[studioIdx].jitterMs = 0.2
            peers[studioIdx].lossPct = 0.0
            peers[studioIdx].lossBp = 0
            peers[studioIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "en0 · UDP", kind: .endpoint),
                HopNode(id: "studio", label: "studio-mac", subtitle: "Direct UDP", kind: .endpoint)
            ]
            peers[studioIdx].edges = [
                HopEdge(id: "e0", label: "Direct UDP", rttText: "4 ms", tone: .ok)
            ]
            peers[studioIdx].candidates = [
                PathCandidate(id: "c0", path: "Direct UDP (192.168.1.18:51820)", rttMs: 4, lossPct: 0.0, scoreMs: 4.0, isActive: true),
                PathCandidate(id: "c1", path: "relay-fra (a1b2c3d4 · UDP)", rttMs: 22, lossPct: 0.0, scoreMs: 22.0, isActive: false)
            ]
            peers[studioIdx].note = "Direct UDP beat relay-fra by 18 ms (> 8 ms + 15% hysteresis)."

            peers[prodIdx].status = .connected
            peers[prodIdx].transport = "Relayed · 2 Hops"
            peers[prodIdx].endpoint = "mesh.normacore.dev:443"
            peers[prodIdx].hopCount = 2
            peers[prodIdx].clientTransport = "udp"
            peers[prodIdx].rttMs = 38
            peers[prodIdx].rttMinMs = 36
            peers[prodIdx].rttAvgMs = 38.1
            peers[prodIdx].rttMaxMs = 41
            peers[prodIdx].jitterMs = 1.1
            peers[prodIdx].lossPct = 0.2
            peers[prodIdx].lossBp = 20
            peers[prodIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "utun · UDP", kind: .endpoint),
                HopNode(id: "fra", label: "relay-fra", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · UDP/443 · 14 ms · 0.0% loss"),
                HopNode(id: "ams", label: "relay-ams", subtitle: "5d4e3f2a", kind: .relay, detail: "Amsterdam · UDP Trunk · 18 ms · 0.2% loss"),
                HopNode(id: "prod", label: "prod-eu-1", subtitle: "CGNAT Peer", kind: .endpoint)
            ]
            peers[prodIdx].edges = [
                HopEdge(id: "e0", label: "UDP", rttText: "14 ms", tone: .primary),
                HopEdge(id: "e1", label: "Trunk UDP", rttText: "18 ms", tone: .primary),
                HopEdge(id: "e2", label: "UDP", rttText: "6 ms", tone: .primary)
            ]
            peers[prodIdx].candidates = [
                PathCandidate(id: "c0", path: "relay-fra → relay-ams (2 hops)", rttMs: 38, lossPct: 0.2, scoreMs: 39.0, isActive: true),
                PathCandidate(id: "c1", path: "relay-lon (1 hop · lossy)", rttMs: 34, lossPct: 4.0, scoreMs: 54.0, isActive: false),
                PathCandidate(id: "c2", path: "relay-fra TCP/443 fallback", rttMs: 46, lossPct: 0.0, scoreMs: 46.0, isActive: false)
            ]
            peers[prodIdx].note = "2 clean relays (39.0 ms) beat a 1-hop lossy shortcut (34 ms + 5×4% = 54.0 ms)."

            if !relays.isEmpty {
                relays[0].health = .healthy
                relays[0].lossText = "0.0%"
            }
            return nil

        case .corp:
            peers[studioIdx].status = .connected
            peers[studioIdx].transport = "TCP/443 Fallback"
            peers[studioIdx].endpoint = "mesh.normacore.dev:443"
            peers[studioIdx].hopCount = 1
            peers[studioIdx].clientTransport = "tcp"
            peers[studioIdx].rttMs = 31
            peers[studioIdx].rttMinMs = 28
            peers[studioIdx].rttAvgMs = 31.2
            peers[studioIdx].rttMaxMs = 35
            peers[studioIdx].jitterMs = 1.4
            peers[studioIdx].lossPct = 0.0
            peers[studioIdx].lossBp = 0
            peers[studioIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "TCP/443 Only", kind: .endpoint),
                HopNode(id: "fra", label: "relay-fra", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · Tier-3 TCP/443 ↔ Peer UDP Bridge"),
                HopNode(id: "studio", label: "studio-mac", subtitle: "UDP/51820", kind: .endpoint)
            ]
            peers[studioIdx].edges = [
                HopEdge(id: "e0", label: "TCP/443", rttText: "19 ms", tone: .warn),
                HopEdge(id: "e1", label: "UDP", rttText: "12 ms", tone: .primary)
            ]
            peers[studioIdx].candidates = [
                PathCandidate(id: "c0", path: "relay-fra TCP/443 → Peer UDP", rttMs: 31, lossPct: 0.0, scoreMs: 31.0, isActive: true),
                PathCandidate(id: "c1", path: "Direct UDP (blocked)", rttMs: nil, lossPct: 100.0, scoreMs: nil, isActive: false)
            ]
            peers[studioIdx].note = "100% UDP egress blocked; switched to Tier-3 TCP/443 without dropping overlay sockets."

            peers[prodIdx].status = .connected
            peers[prodIdx].transport = "TCP/443 Fallback"
            peers[prodIdx].endpoint = "mesh.normacore.dev:443"
            peers[prodIdx].hopCount = 2
            peers[prodIdx].clientTransport = "tcp"
            peers[prodIdx].rttMs = 49
            peers[prodIdx].rttMinMs = 45
            peers[prodIdx].rttAvgMs = 49.4
            peers[prodIdx].rttMaxMs = 55
            peers[prodIdx].jitterMs = 2.1
            peers[prodIdx].lossPct = 0.0
            peers[prodIdx].lossBp = 0
            peers[prodIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "TCP/443 Only", kind: .endpoint),
                HopNode(id: "fra", label: "relay-fra", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · TCP/443 Ingress"),
                HopNode(id: "ams", label: "relay-ams", subtitle: "5d4e3f2a", kind: .relay, detail: "Amsterdam · Authenticated TCP Trunk"),
                HopNode(id: "prod", label: "prod-eu-1", subtitle: "UDP", kind: .endpoint)
            ]
            peers[prodIdx].edges = [
                HopEdge(id: "e0", label: "TCP/443", rttText: "19 ms", tone: .warn),
                HopEdge(id: "e1", label: "Trunk TCP", rttText: "24 ms", tone: .warn),
                HopEdge(id: "e2", label: "UDP", rttText: "6 ms", tone: .primary)
            ]
            peers[prodIdx].candidates = [
                PathCandidate(id: "c0", path: "relay-fra (TCP/443) → relay-ams", rttMs: 49, lossPct: 0.0, scoreMs: 49.0, isActive: true)
            ]
            peers[prodIdx].note = "Active overlay sessions bridged cleanly over TCP/443."

            if !relays.isEmpty {
                relays[0].health = .degraded
                relays[0].lossText = "100%"
            }
            return PreviewLogNotice(
                kind: .route,
                title: "Switched to TCP/443 fallback",
                detail: "UDP egress blocked; all peers online via Tier-3 TCP.",
                tone: .warn
            )

        case .failover:
            if !relays.isEmpty {
                relays[0].health = .degraded
                relays[0].lossText = "22.0%"
            }
            peers[prodIdx].status = .connected
            peers[prodIdx].transport = "Rerouted · 2 Hops"
            peers[prodIdx].endpoint = "relay-lon.normacore.dev:443"
            peers[prodIdx].hopCount = 2
            peers[prodIdx].clientTransport = "udp"
            peers[prodIdx].migrationsTotal = max(peers[prodIdx].migrationsTotal, 4)
            peers[prodIdx].rttMs = 51
            peers[prodIdx].rttMinMs = 48
            peers[prodIdx].rttAvgMs = 51.2
            peers[prodIdx].rttMaxMs = 56
            peers[prodIdx].jitterMs = 1.9
            peers[prodIdx].lossPct = 0.4
            peers[prodIdx].lossBp = 40
            peers[prodIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "utun · UDP", kind: .endpoint),
                HopNode(id: "lon", label: "relay-lon", subtitle: "7c6b5a4d", kind: .relay, detail: "London · Failover Ingress · 19 ms · 0.0% loss"),
                HopNode(id: "ams", label: "relay-ams", subtitle: "5d4e3f2a", kind: .relay, detail: "Amsterdam · UDP Trunk · 26 ms · 0.4% loss"),
                HopNode(id: "prod", label: "prod-eu-1", subtitle: "CGNAT Peer", kind: .endpoint)
            ]
            peers[prodIdx].edges = [
                HopEdge(id: "e0", label: "UDP", rttText: "19 ms", tone: .primary),
                HopEdge(id: "e1", label: "Trunk UDP", rttText: "26 ms", tone: .primary),
                HopEdge(id: "e2", label: "UDP", rttText: "6 ms", tone: .primary)
            ]
            peers[prodIdx].candidates = [
                PathCandidate(id: "c0", path: "relay-lon → relay-ams (2 hops)", rttMs: 51, lossPct: 0.4, scoreMs: 53.0, isActive: true),
                PathCandidate(id: "c1", path: "relay-fra → relay-ams (degraded)", rttMs: 38, lossPct: 22.0, scoreMs: 148.0, isActive: false)
            ]
            peers[prodIdx].note = "relay-fra hit 22% probe loss (score 148 ms); federation rerouted via relay-lon in 940 ms."
            selectedPeerId = "prod-eu-1"
            return PreviewLogNotice(
                kind: .route,
                title: "Failover: relay-fra → relay-lon",
                detail: "prod-eu-1.mesh rerouted around 22% loss in 940 ms.",
                tone: .warn
            )

        case .wake:
            peers[studioIdx].status = .reconnecting
            peers[studioIdx].transport = "Reconnecting…"
            peers[studioIdx].rttMs = 19
            peers[studioIdx].lossPct = 0.0
            peers[studioIdx].lossBp = 0
            peers[studioIdx].reconnectsTotal += 1
            peers[studioIdx].hops = [
                HopNode(id: "you", label: "You", subtitle: "Wake · en0", kind: .endpoint),
                HopNode(id: "studio", label: "studio-mac", subtitle: "PATH_CHALLENGE", kind: .endpoint)
            ]
            peers[studioIdx].edges = [
                HopEdge(id: "e0", label: "PATH_CHALLENGE", rttText: "probing", tone: .warn)
            ]
            peers[studioIdx].note = "MonotonicClock detected macOS sleep; refreshing DNS and probing direct + relay paths (10 s peer timeout)."
            selectedPeerId = "studio-mac"
            return PreviewLogNotice(
                kind: .route,
                title: "macOS wake — rebinding sockets",
                detail: "Triggered DNS refresh and PATH_CHALLENGE probes.",
                tone: .warn
            )
        }
    }

    public static func applyRelayOnlyEnabled(to peers: inout [PeerItem]) {
        guard let idx = peers.firstIndex(where: { $0.id == "studio-mac" }) else { return }
        peers[idx].transport = "Relayed · 1 Hop"
        peers[idx].endpoint = "relay-fra (a1b2c3d4)"
        peers[idx].hopCount = 1
        peers[idx].clientTransport = "udp"
        peers[idx].migrationsTotal += 1
        peers[idx].rttMs = 22
        peers[idx].rttMinMs = 20
        peers[idx].rttAvgMs = 22.0
        peers[idx].rttMaxMs = 24
        peers[idx].jitterMs = 0.8
        peers[idx].hops = [
            HopNode(id: "you", label: "You", subtitle: "Relay-Only", kind: .endpoint),
            HopNode(id: "fra", label: "relay-fra", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · UDP/443 · 14 ms · 0.0% loss"),
            HopNode(id: "studio", label: "studio-mac", subtitle: "UDP", kind: .endpoint)
        ]
        peers[idx].edges = [
            HopEdge(id: "e0", label: "UDP", rttText: "14 ms", tone: .primary),
            HopEdge(id: "e1", label: "UDP", rttText: "8 ms", tone: .primary)
        ]
        peers[idx].candidates = [
            PathCandidate(id: "c0", path: "relay-fra (a1b2c3d4 · UDP)", rttMs: 22, lossPct: 0.0, scoreMs: 22.0, isActive: true),
            PathCandidate(id: "c1", path: "Direct UDP (disabled by --relay-only)", rttMs: nil, lossPct: nil, scoreMs: nil, isActive: false)
        ]
        peers[idx].note = "Relay-only active: zero direct UDP probes or LAN/WAN address hints."
    }

    // MARK: - Telemetry Simulation

    public static func tickTelemetry(
        peers: inout [PeerItem],
        uptimeSeconds: inout Int,
        rekeySecondsRemaining: inout Int?,
        dnsRefreshSecondsRemaining: inout Int,
        settings: NcmeshSettings
    ) -> (downMbps: Double, upMbps: Double) {
        uptimeSeconds += 1
        let currentRekey = rekeySecondsRemaining ?? settings.telemetry.rekeyCycleSeconds
        rekeySecondsRemaining = currentRekey > 1
            ? currentRekey - 1
            : settings.telemetry.rekeyCycleSeconds
        dnsRefreshSecondsRemaining = dnsRefreshSecondsRemaining > 1
            ? dnsRefreshSecondsRemaining - 1
            : settings.telemetry.dnsRefreshIntervalSeconds

        var totalRx = 0.0
        var totalTx = 0.0
        for idx in peers.indices {
            guard peers[idx].status == .connected, let baseRtt = peers[idx].rttMs else {
                if let rxAge = peers[idx].lastRxAgeSec {
                    peers[idx].lastRxAgeSec = rxAge + 1
                }
                if let txAge = peers[idx].lastTxAgeSec {
                    peers[idx].lastTxAgeSec = txAge + 1
                }
                continue
            }
            let rttSwing = baseRtt > 20 ? 2.2 : 0.5
            let nextRtt = max(1.0, ((baseRtt + Double.random(in: -0.5...0.5) * rttSwing) * 10).rounded() / 10)
            let nextRx = max(0.2, ((peers[idx].rxMbps + Double.random(in: -0.4...0.4)) * 10).rounded() / 10)
            let nextTx = max(0.1, ((peers[idx].txMbps + Double.random(in: -0.15...0.15)) * 10).rounded() / 10)
            if !peers[idx].historyRtt.isEmpty {
                peers[idx].historyRtt.removeFirst()
            }
            peers[idx].historyRtt.append(nextRtt)
            if !peers[idx].historyMbps.isEmpty {
                peers[idx].historyMbps.removeFirst()
            }
            peers[idx].historyMbps.append(nextRx)
            peers[idx].rxMbps = nextRx
            peers[idx].txMbps = nextTx

            peers[idx].sessionUptimeSec += 1
            let rxDeltaBytes = UInt64(max(128.0, nextRx * 125_000.0))
            let txDeltaBytes = UInt64(max(64.0, nextTx * 125_000.0))
            let rxDeltaPkts = max(1, rxDeltaBytes / 1180)
            let txDeltaPkts = max(1, txDeltaBytes / 1180)
            peers[idx].rxBytes &+= rxDeltaBytes
            peers[idx].rxRawBytes &+= rxDeltaBytes
            peers[idx].txBytes &+= txDeltaBytes
            peers[idx].rxPackets &+= rxDeltaPkts
            peers[idx].txPackets &+= txDeltaPkts
            peers[idx].rxMessages &+= rxDeltaPkts
            peers[idx].lastRxAgeSec = 0
            peers[idx].lastTxAgeSec = 0
            peers[idx].lastRecordSeq = (peers[idx].lastRecordSeq ?? 0) &+ rxDeltaPkts
            peers[idx].lastRecordNum = (peers[idx].lastRecordNum ?? 0) &+ rxDeltaPkts

            let samples = peers[idx].historyRtt.filter { $0 > 0 }
            if let minVal = samples.min(), let maxVal = samples.max() {
                let avg = samples.reduce(0, +) / Double(samples.count)
                var jitterSum = 0.0
                if samples.count > 1 {
                    for i in 1..<samples.count {
                        jitterSum += abs(samples[i] - samples[i - 1])
                    }
                    jitterSum /= Double(samples.count - 1)
                }
                peers[idx].rttMinMs = UInt64(minVal.rounded())
                peers[idx].rttMaxMs = UInt64(maxVal.rounded())
                peers[idx].rttAvgMs = (avg * 10).rounded() / 10
                peers[idx].jitterMs = (jitterSum * 10).rounded() / 10
            }

            totalRx += nextRx
            totalTx += nextTx
        }

        return ((totalRx * 10).rounded() / 10, (totalTx * 10).rounded() / 10)
    }

    // MARK: - Preview Mutations & Formatters

    public static func makeImportedPeer(
        parsed: ParsedPairingUri,
        relayOnly: Bool,
        settings: NcmeshSettings
    ) -> PeerItem {
        let id = parsed.peerId
        let historyCount = settings.telemetryHistoryLength()
        let baseRtt = Array(repeating: 16.0, count: historyCount)
        let baseMbps = Array(repeating: 1.8, count: historyCount)
        return PeerItem(
            id: id,
            nodeIdHex: "e4c9a10b3f720000000000000000000000000000000000000000000000000000000000000000000000000000000088c1",
            slug: id,
            name: parsed.peerName,
            shortId: "e4c9a10b",
            ipv6: "fd00:e4c9:a10b:3f72::88c1",
            ipv4: "100.64.44.5",
            role: "Initiator",
            floor: 1,
            canExit: false,
            status: .connected,
            transport: relayOnly ? "Relayed · 1 Hop" : "Direct UDP",
            endpoint: relayOnly ? "mesh.normacore.dev:443" : "192.168.1.88:51820",
            rttMs: 16,
            rttMinMs: 14,
            rttAvgMs: 16.0,
            rttMaxMs: 18,
            jitterMs: 0.6,
            lossPct: 0.0,
            lossBp: 0,
            rxMbps: 1.8,
            txMbps: 0.9,
            rxBytes: 245_760,
            txBytes: 118_400,
            rxRawBytes: 245_760,
            rxPackets: 214,
            txPackets: 112,
            rxMessages: 214,
            sessionUptimeSec: 4,
            lastRxAgeSec: 0,
            lastTxAgeSec: 0,
            lastRecordSeq: 214,
            lastRecordNum: 214,
            migrationsTotal: 0,
            rekeysTotal: 1,
            reconnectsTotal: 1,
            hopCount: relayOnly ? 1 : 0,
            clientTransport: relayOnly ? "udp" : "direct",
            spoofDrops: 0,
            txDrops: 0,
            nonIpDrops: 0,
            historyRtt: baseRtt,
            historyMbps: baseMbps,
            hops: [
                HopNode(id: "you", label: "You", subtitle: "en0 · UDP", kind: .endpoint),
                HopNode(id: id, label: id, subtitle: relayOnly ? "Relayed UDP" : "Direct UDP", kind: .endpoint)
            ],
            edges: [
                HopEdge(id: "e0", label: relayOnly ? "Relayed UDP" : "Direct UDP", rttText: "16 ms", tone: relayOnly ? .primary : .ok)
            ],
            candidates: [
                PathCandidate(id: "c0", path: relayOnly ? "relay-us (1 hop)" : "Direct UDP", rttMs: 16, lossPct: 0.0, scoreMs: 16.0, isActive: true)
            ],
            note: "Paired via permanent private address; ML-DSA-65 key pinned."
        )
    }

    public static func bringPeerOnlineAfterReprobe(_ peer: inout PeerItem) {
        peer.status = .connected
        peer.transport = "Relayed · 1 Hop"
        peer.endpoint = "mesh.normacore.dev:443"
        peer.hopCount = 1
        peer.clientTransport = "udp"
        peer.rttMs = 44
        peer.rttMinMs = 42
        peer.rttAvgMs = 44.0
        peer.rttMaxMs = 47
        peer.jitterMs = 1.2
        peer.lossPct = 0.0
        peer.lossBp = 0
        peer.sessionUptimeSec = 1
        peer.lastRxAgeSec = 0
        peer.lastTxAgeSec = 0
        peer.reconnectsTotal += 1
        peer.hops = [
            HopNode(id: "you", label: "You", subtitle: "UDP", kind: .endpoint),
            HopNode(id: "eu", label: "relay-eu", subtitle: "a1b2c3d4", kind: .relay, detail: "Frankfurt · UDP/443"),
            HopNode(id: peer.id, label: peer.displayLabel, subtitle: "UDP", kind: .endpoint)
        ]
        peer.edges = [
            HopEdge(id: "e0", label: "UDP", rttText: "14 ms", tone: .primary),
            HopEdge(id: "e1", label: "UDP", rttText: "30 ms", tone: .primary)
        ]
        peer.candidates = [
            PathCandidate(id: "c0", path: "relay-eu (1 hop)", rttMs: 44, lossPct: 0.0, scoreMs: 44.0, isActive: true)
        ]
        peer.note = "Peer came online via relay-eu."
    }

    public static func buildShareUri(
        identity: LocalIdentity,
        relays: [RelayItem],
        options: ShareUriOptions,
        relayOnly: Bool
    ) -> String {
        let hostSlug = identity.hostname.replacingOccurrences(of: ".mesh", with: "")
        var uri = options.permanentPrivate
            ? "ncmesh://priv_\(identity.shortId)k9x0..."
            : "ncmesh://\(identity.shortId)0811..."
        if options.embedOperatorRelays {
            let udpRelay = relays.first(where: { $0.proto == .udp && !$0.isPeerScoped })?.address
                ?? "mesh.normacore.dev:443"
            uri += "@\(udpRelay)"
        }
        var queryItems: [String] = []
        if options.embedOperatorRelays {
            let tcpRelay = relays.first(where: { $0.proto == .tcp && !$0.isPeerScoped })?.address
                ?? "mesh.normacore.dev:443"
            queryItems.append("tcp=\(tcpRelay)")
        }
        if options.includeDirectLanHint && !relayOnly {
            queryItems.append("direct=192.168.1.42:51820")
        }
        if !queryItems.isEmpty {
            uri += "?" + queryItems.joined(separator: "&")
        }
        uri += "#\(hostSlug)"
        return uri
    }

    public static func buildDiagnostics(
        settings: NcmeshSettings,
        posture: TunnelPosture,
        vpnEnabled: Bool,
        localIdentity: LocalIdentity,
        peers: [PeerItem],
        spoofDrops: UInt64,
        lastImportedUriRedacted: String
    ) -> String {
        var lines: [String] = [
            "ncmesh-macos \(settings.bundle.versionString) · Demo Scenarios \(vpnEnabled ? "active" : "stopped") (\(posture.interfaceName), MTU \(posture.mtuBytes))",
            "seed: [DEMO — omitted]",
            "local: \(localIdentity.shortId)... · overlay: \(localIdentity.ipv6) · loop-guard: \(posture.loopGuardPosture)"
        ]
        for peer in peers.prefix(4) where peer.isOnline {
            let transportSlug = peer.isDirect ? "direct_udp" : (peer.isTcpFallback ? "relay_tcp" : "relay_udp")
            let rtt = peer.rttMs.map { "\(Int($0.rounded()))ms" } ?? "n/a"
            let loss = peer.lossPct.map { String(format: "%.1f%%", $0) } ?? "n/a"
            let relayHops = peer.hops.filter { $0.kind == .relay }.map { "\($0.subtitle)(udp)" }
            let hopSuffix = relayHops.isEmpty ? "" : " hops=[\(relayHops.joined(separator: "->"))]"
            lines.append("peer \(peer.displayLabel): CONNECTED \(transportSlug) \(rtt) loss=\(loss)\(hopSuffix) floor=\(peer.floor) spoof_drops=\(spoofDrops)")
        }
        lines.append("last_uri_import: \(lastImportedUriRedacted)")
        return lines.joined(separator: "\n")
    }
}
