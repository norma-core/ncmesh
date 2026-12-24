import Darwin
import Foundation
import NetworkExtension

/// Pure, testable route specification for IPv6 tunnel routes.
public struct IPv6RouteSpec: Equatable, Hashable, Sendable {
    public let destinationAddress: String
    public let networkPrefixLength: Int

    public init(destinationAddress: String, networkPrefixLength: Int) {
        self.destinationAddress = destinationAddress
        self.networkPrefixLength = networkPrefixLength
    }
}

/// Pure, testable route specification for IPv4 tunnel routes.
public struct IPv4RouteSpec: Equatable, Hashable, Sendable {
    public let destinationAddress: String
    public let subnetMask: String

    public init(destinationAddress: String, subnetMask: String) {
        self.destinationAddress = destinationAddress
        self.subnetMask = subnetMask
    }
}

/// Pure, testable split-DNS configuration specification.
public struct DNSRouteSpec: Equatable, Sendable {
    public let servers: [String]
    public let matchDomains: [String]
    public let searchDomains: [String]

    public init(servers: [String], matchDomains: [String], searchDomains: [String]) {
        self.servers = servers
        self.matchDomains = matchDomains
        self.searchDomains = searchDomains
    }
}

/// Deterministic tunnel route plan produced by `TunnelRouteBuilder` before converting to `NEPacketTunnelNetworkSettings`.
public struct TunnelRoutePlan: Equatable, Sendable {
    public let mtuBytes: Int
    public let tunnelRemoteAddress: String
    public let localOverlayIpv6: String
    public let localOverlayIpv6Addresses: [String]
    public let includedIpv6Routes: [IPv6RouteSpec]
    public let excludedIpv6Routes: [IPv6RouteSpec]
    public let ipv4Enabled: Bool
    public let localCgnatIpv4: String?
    public let localCgnatIpv4Addresses: [String]
    public let cgnatSubnetMask: String
    public let cgnatSubnetMasks: [String]
    public let includedIpv4Routes: [IPv4RouteSpec]
    public let excludedIpv4Routes: [IPv4RouteSpec]
    public let dns: DNSRouteSpec?
    public let excludedUnderlayIpv4: [String]
    public let excludedUnderlayIpv6: [String]

    public init(
        mtuBytes: Int,
        tunnelRemoteAddress: String,
        localOverlayIpv6: String,
        localOverlayIpv6Addresses: [String]? = nil,
        includedIpv6Routes: [IPv6RouteSpec],
        excludedIpv6Routes: [IPv6RouteSpec],
        ipv4Enabled: Bool,
        localCgnatIpv4: String?,
        localCgnatIpv4Addresses: [String]? = nil,
        cgnatSubnetMask: String,
        cgnatSubnetMasks: [String]? = nil,
        includedIpv4Routes: [IPv4RouteSpec],
        excludedIpv4Routes: [IPv4RouteSpec],
        dns: DNSRouteSpec?,
        excludedUnderlayIpv4: [String],
        excludedUnderlayIpv6: [String]
    ) {
        let resolvedV6 = (localOverlayIpv6Addresses?.isEmpty == false)
            ? (localOverlayIpv6Addresses ?? [localOverlayIpv6])
            : [localOverlayIpv6]
        let resolvedV4: [String]
        if let explicitV4 = localCgnatIpv4Addresses, !explicitV4.isEmpty {
            resolvedV4 = explicitV4
        } else if let singleV4 = localCgnatIpv4 {
            resolvedV4 = [singleV4]
        } else {
            resolvedV4 = []
        }
        let resolvedV4Masks: [String]
        if let explicitMasks = cgnatSubnetMasks, explicitMasks.count == resolvedV4.count {
            resolvedV4Masks = explicitMasks
        } else if resolvedV4.count > 1 {
            resolvedV4Masks = Array(repeating: "255.255.255.255", count: resolvedV4.count)
        } else if resolvedV4.count == 1 {
            resolvedV4Masks = [cgnatSubnetMask]
        } else {
            resolvedV4Masks = []
        }

        self.mtuBytes = mtuBytes
        self.tunnelRemoteAddress = tunnelRemoteAddress
        self.localOverlayIpv6 = resolvedV6.first ?? localOverlayIpv6
        self.localOverlayIpv6Addresses = resolvedV6
        self.includedIpv6Routes = includedIpv6Routes
        self.excludedIpv6Routes = excludedIpv6Routes
        self.ipv4Enabled = ipv4Enabled
        self.localCgnatIpv4 = resolvedV4.first
        self.localCgnatIpv4Addresses = resolvedV4
        self.cgnatSubnetMask = resolvedV4Masks.first ?? cgnatSubnetMask
        self.cgnatSubnetMasks = resolvedV4Masks
        self.includedIpv4Routes = includedIpv4Routes
        self.excludedIpv4Routes = excludedIpv4Routes
        self.dns = dns
        self.excludedUnderlayIpv4 = excludedUnderlayIpv4
        self.excludedUnderlayIpv6 = excludedUnderlayIpv6
    }
}

/// Pure helper that constructs macOS `utun` IPv6, IPv4, split-DNS, and dynamic underlay loop-guard
/// `excludedRoutes` for both mesh-only and full-tunnel exit-node modes.
public enum TunnelRouteBuilder {
    // MARK: - Multi-Identity Hub Policy Resolution

    /// Resolves the effective hub exit node ID for `NEPacketTunnelNetworkSettings` (`0.0.0.0/0` + `::/0`)
    /// from running identities' exit map:
    /// - `"default"` wins unbound default routes when running with an active exit node.
    /// - A single running non-default identity with an active exit node owns `0/0`.
    /// - Zero exits OR `>= 2` non-default running identities with exit nodes (`.ambiguous`) returns `nil`
    ///   so `0/0` is omitted instead of blackholing unbound macOS traffic.
    public static func resolveHubExitNodeId(exitNodeByIdentity: [String: String]) -> String? {
        if let trackedDefault = exitNodeByIdentity["default"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !trackedDefault.isEmpty {
            return trackedDefault
        }
        let nonDefaultExits = exitNodeByIdentity.compactMap { (key, value) -> String? in
            guard key != "default" else { return nil }
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        guard nonDefaultExits.count == 1 else {
            return nil
        }
        return nonDefaultExits[0]
    }

    /// Resolves effective hub exit node and split-DNS state across all identities, strictly filtering
    /// to `running == true` so stopped identities never install `0/0` or `NEDNSSettings`.
    public static func resolveHubRoutingPolicy(
        identities: [LocalIdentitySummary]
    ) -> (exitNodeId: String?, splitDnsEnabled: Bool, exitNodeByIdentity: [String: String], splitDnsByIdentity: [String: Bool]) {
        var exits: [String: String] = [:]
        var splitDns: [String: Bool] = [:]
        for item in identities where item.running {
            splitDns[item.id] = item.splitDnsEnabled
            if let exit = item.exitNodeId?.trimmingCharacters(in: .whitespacesAndNewlines), !exit.isEmpty {
                exits[item.id] = exit
            }
        }
        let resolvedExit = resolveHubExitNodeId(exitNodeByIdentity: exits)
        let resolvedSplitDns = splitDns.values.contains(true)
        return (resolvedExit, resolvedSplitDns, exits, splitDns)
    }

    // MARK: - Pure CIDR Parsing Helpers

    /// Parses an IPv6 CIDR string (e.g. `"fd00::/16"`, `"fd6e::/16"`) into a canonical `IPv6RouteSpec`.
    public static func parseIpv6Cidr(_ cidr: String) -> IPv6RouteSpec? {
        guard let parsed = parseIpv6Network(cidr) else { return nil }
        guard let formatted = formatIpv6(parsed.networkBytes) else { return nil }
        return IPv6RouteSpec(destinationAddress: formatted, networkPrefixLength: parsed.prefixLength)
    }

    /// Parses an IPv4 CIDR string (e.g. `"198.18.0.0/15"`, `"172.31.0.0/16"`, `"100.64.0.0/10"`)
    /// into a canonical `IPv4RouteSpec` with dotted-quad network address and subnet mask.
    public static func parseIpv4Cidr(_ cidr: String) -> IPv4RouteSpec? {
        guard let parsed = parseIpv4Network(cidr) else { return nil }
        guard let networkStr = formatIpv4(parsed.networkHost),
              let maskStr = formatIpv4(parsed.mask) else {
            return nil
        }
        return IPv4RouteSpec(destinationAddress: networkStr, subnetMask: maskStr)
    }

    /// Derives the in-tunnel Split DNS IPv6 responder address (`<prefix>::53`) from an IPv6 CIDR.
    public static func deriveDnsIpv6(
        from cidr: String,
        settings: NcmeshSettings = .standard
    ) -> String? {
        guard let parsed = parseIpv6Network(cidr),
              parsed.prefixLength <= settings.tunnel.dnsMaxIpv6PrefixLength else {
            return nil
        }
        var bytes = parsed.networkBytes
        bytes[15] = settings.tunnel.dnsIpv6HostOffset
        return formatIpv6(bytes)
    }

    /// Derives the in-tunnel Split DNS IPv4 responder address (`network | 53`) from an IPv4 CIDR.
    public static func deriveDnsIpv4(
        from cidr: String,
        settings: NcmeshSettings = .standard
    ) -> String? {
        let hostOffset = UInt32(settings.tunnel.dnsIpv4HostOffset)
        guard let parsed = parseIpv4Network(cidr), (~parsed.mask) >= hostOffset else { return nil }
        return formatIpv4(parsed.networkHost | hostOffset)
    }

    /// Builds a pure, deterministic `TunnelRoutePlan`.
    /// When `exitNodeId != nil`, dynamically excludes `/32` IPv4 and `/128` IPv6 host routes for every
    /// resolved relay IP and connected direct peer underlay IP to prevent tunnel routing loops.
    ///
    /// Optional dynamic address-space overrides (`overlayIpv6PrefixCidr`, `ipv4OverlayPrefixCidr`,
    /// `dnsServerIpv6`, `dnsServerIpv4`) default to `settings.tunnel.*` when omitted for backward
    /// compatibility. Passing `ipv4OverlayPrefixCidr` as `"unavailable"` or `"disabled"` omits IPv4
    /// settings cleanly when no exit node is active and switches split DNS to IPv6-only.
    public static func buildPlan(
        settings: NcmeshSettings = .standard,
        localOverlayIpv6: String,
        localCgnatIpv4: String,
        splitDnsEnabled: Bool,
        cgnatIpv4Enabled: Bool,
        exitNodeId: String?,
        underlayExcludedIps: [String] = [],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil,
        dnsServerIpv6: String? = nil,
        dnsServerIpv4: String? = nil,
        localOverlayIpv6Addresses: [String]? = nil,
        localCgnatIpv4Addresses: [String]? = nil
    ) -> TunnelRoutePlan {
        let resolvedLocalV6Addrs = normalizeLocalAddresses(localOverlayIpv6Addresses, fallback: localOverlayIpv6)
        let resolvedLocalV4OverlayAddrs = normalizeLocalAddresses(localCgnatIpv4Addresses, fallback: localCgnatIpv4)
        let exitActive = exitNodeId.map { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? false
        let (dynamicV4, dynamicV6) = exitActive
            ? partitionCanonicalUnderlayIps(
                underlayExcludedIps,
                overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
                ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr
            )
            : ([], [])

        // Resolve active IPv6 overlay prefix (defaulting to settings.tunnel.overlayIpv6Prefix/Length).
        let resolvedIpv6Route: IPv6RouteSpec
        if let rawV6 = overlayIpv6PrefixCidr, let parsedV6 = parseIpv6Cidr(rawV6) {
            resolvedIpv6Route = parsedV6
        } else {
            resolvedIpv6Route = IPv6RouteSpec(
                destinationAddress: settings.tunnel.overlayIpv6Prefix,
                networkPrefixLength: settings.tunnel.overlayIpv6PrefixLength
            )
        }

        // Resolve active IPv4 overlay prefix (handling explicit "unavailable"/"disabled" fallback).
        let resolvedIpv4Route: IPv4RouteSpec?
        let resolvedIpv4Network: ParsedIpv4Network?
        if let rawV4 = ipv4OverlayPrefixCidr {
            let normalized = rawV4.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if normalized.isEmpty || normalized == "unavailable" || normalized == "disabled" {
                resolvedIpv4Route = nil
                resolvedIpv4Network = nil
            } else {
                resolvedIpv4Route = parseIpv4Cidr(rawV4)
                resolvedIpv4Network = parseIpv4Network(rawV4)
            }
        } else {
            resolvedIpv4Route = IPv4RouteSpec(
                destinationAddress: settings.tunnel.cgnatIpv4Network,
                subnetMask: settings.tunnel.cgnatIpv4SubnetMask
            )
            resolvedIpv4Network = parseIpv4Network(settings.defaultCgnatIpv4Cidr())
        }

        // IPv6 overlay: deterministic ULA /128 address(es) with active /16 route (+ optional ::/0 exit node).
        var includedV6: [IPv6RouteSpec] = [resolvedIpv6Route]
        var excludedV6: [IPv6RouteSpec] = settings.tunnel.excludedBaseIpv6Cidrs.compactMap { parseIpv6Cidr($0) }
        if exitActive {
            includedV6.append(IPv6RouteSpec(destinationAddress: "::", networkPrefixLength: 0))
            for ip in dynamicV6 {
                excludedV6.append(IPv6RouteSpec(destinationAddress: ip, networkPrefixLength: 128))
            }
        }

        // IPv4 dynamic overlay route + optional 0.0.0.0/0 exit node with underlay bypass.
        let ipv4OverlayActive = cgnatIpv4Enabled && resolvedIpv4Route != nil
        let ipv4Enabled = ipv4OverlayActive || exitActive
        let effectiveLocalIpv4Addresses: [String]
        let effectiveIpv4SubnetMasks: [String]
        let effectiveIpv4SubnetMask: String
        if ipv4OverlayActive, let overlayV4Route = resolvedIpv4Route {
            effectiveLocalIpv4Addresses = resolvedLocalV4OverlayAddrs
            if resolvedLocalV4OverlayAddrs.count > 1 || localCgnatIpv4Addresses != nil {
                // Multi-address single-utun uses /32 host masks per identity address so BSD never
                // collides interface routes while `includedRoutes` carries the full overlay CIDR.
                effectiveIpv4SubnetMasks = Array(
                    repeating: "255.255.255.255",
                    count: effectiveLocalIpv4Addresses.count
                )
                effectiveIpv4SubnetMask = "255.255.255.255"
            } else {
                effectiveIpv4SubnetMasks = [overlayV4Route.subnetMask]
                effectiveIpv4SubnetMask = overlayV4Route.subnetMask
            }
        } else if exitActive {
            // Use a /32 host mask and non-conflicting RFC 5737 fallback IP so 100.64.0.0/10 is never implicitly routed.
            effectiveLocalIpv4Addresses = [settings.tunnel.tunnelFallbackIpv4]
            effectiveIpv4SubnetMasks = ["255.255.255.255"]
            effectiveIpv4SubnetMask = "255.255.255.255"
        } else {
            effectiveLocalIpv4Addresses = []
            effectiveIpv4SubnetMasks = []
            effectiveIpv4SubnetMask = "255.255.255.255"
        }

        var includedV4: [IPv4RouteSpec] = []
        var excludedV4: [IPv4RouteSpec] = []
        if ipv4Enabled {
            if ipv4OverlayActive, let overlayV4Route = resolvedIpv4Route {
                includedV4.append(overlayV4Route)
            }
            excludedV4.append(contentsOf: settings.tunnel.excludedBaseIpv4Cidrs.compactMap { parseIpv4Cidr($0) })
            if exitActive {
                includedV4.append(IPv4RouteSpec(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0"))
                // Exclude non-overlapping RFC1918 LAN underlay ranges; omit any range that overlaps a shifted IPv4 overlay.
                let activeOverlayV4 = ipv4OverlayActive ? resolvedIpv4Network : nil
                for rfc1918Cidr in settings.tunnel.excludedRfc1918Ipv4Cidrs {
                    guard let rfcNet = parseIpv4Network(rfc1918Cidr),
                          let rfcSpec = parseIpv4Cidr(rfc1918Cidr) else {
                        continue
                    }
                    if let activeOverlayV4, activeOverlayV4.overlaps(rfcNet) {
                        continue
                    }
                    excludedV4.append(rfcSpec)
                }
                for ip in dynamicV4 {
                    excludedV4.append(IPv4RouteSpec(destinationAddress: ip, subnetMask: "255.255.255.255"))
                }
            }
        }

        // Split DNS for *.mesh handled in-process by ncmesh-vpn-core UDP/53 responder.
        let dns: DNSRouteSpec?
        if splitDnsEnabled {
            let trimmedDnsV6 = dnsServerIpv6?.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedDnsV6: String
            if let explicitV6 = trimmedDnsV6, !explicitV6.isEmpty {
                resolvedDnsV6 = explicitV6
            } else if let rawV6 = overlayIpv6PrefixCidr, let derivedV6 = deriveDnsIpv6(from: rawV6, settings: settings) {
                resolvedDnsV6 = derivedV6
            } else {
                resolvedDnsV6 = settings.tunnel.dnsServerIpv6
            }

            var servers: [String] = [resolvedDnsV6]
            if ipv4OverlayActive {
                let trimmedDnsV4 = dnsServerIpv4?.trimmingCharacters(in: .whitespacesAndNewlines)
                if let explicitV4 = trimmedDnsV4, !explicitV4.isEmpty {
                    servers.append(explicitV4)
                } else if let rawV4 = ipv4OverlayPrefixCidr, let derivedV4 = deriveDnsIpv4(from: rawV4, settings: settings) {
                    servers.append(derivedV4)
                } else {
                    servers.append(settings.tunnel.dnsServerIpv4)
                }
            }

            dns = DNSRouteSpec(
                servers: servers,
                matchDomains: settings.tunnel.splitDnsMatchDomains,
                searchDomains: settings.tunnel.splitDnsMatchDomains
            )
        } else {
            dns = nil
        }

        return TunnelRoutePlan(
            mtuBytes: settings.tunnelMtuBytes(),
            tunnelRemoteAddress: settings.tunnel.tunnelRemoteAddress,
            localOverlayIpv6: resolvedLocalV6Addrs.first ?? localOverlayIpv6,
            localOverlayIpv6Addresses: resolvedLocalV6Addrs,
            includedIpv6Routes: includedV6,
            excludedIpv6Routes: excludedV6,
            ipv4Enabled: ipv4Enabled,
            localCgnatIpv4: effectiveLocalIpv4Addresses.first,
            localCgnatIpv4Addresses: effectiveLocalIpv4Addresses,
            cgnatSubnetMask: effectiveIpv4SubnetMask,
            cgnatSubnetMasks: effectiveIpv4SubnetMasks,
            includedIpv4Routes: includedV4,
            excludedIpv4Routes: excludedV4,
            dns: dns,
            excludedUnderlayIpv4: dynamicV4,
            excludedUnderlayIpv6: dynamicV6
        )
    }

    /// Multi-address overload accepting all simultaneously active local IPv6 & IPv4 addresses
    /// (with `"default"` always placed at index `0` when running).
    public static func buildPlan(
        settings: NcmeshSettings = .standard,
        localOverlayIpv6Addresses: [String],
        localCgnatIpv4Addresses: [String],
        splitDnsEnabled: Bool,
        cgnatIpv4Enabled: Bool,
        exitNodeId: String?,
        underlayExcludedIps: [String] = [],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil,
        dnsServerIpv6: String? = nil,
        dnsServerIpv4: String? = nil
    ) -> TunnelRoutePlan {
        buildPlan(
            settings: settings,
            localOverlayIpv6: localOverlayIpv6Addresses.first ?? settings.tunnel.defaultLocalOverlayIpv6,
            localCgnatIpv4: localCgnatIpv4Addresses.first ?? settings.tunnel.defaultLocalCgnatIpv4,
            splitDnsEnabled: splitDnsEnabled,
            cgnatIpv4Enabled: cgnatIpv4Enabled,
            exitNodeId: exitNodeId,
            underlayExcludedIps: underlayExcludedIps,
            overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
            ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr,
            dnsServerIpv6: dnsServerIpv6,
            dnsServerIpv4: dnsServerIpv4,
            localOverlayIpv6Addresses: localOverlayIpv6Addresses,
            localCgnatIpv4Addresses: localCgnatIpv4Addresses
        )
    }

    /// Converts a `TunnelRoutePlan` into `NEPacketTunnelNetworkSettings`.
    public static func buildNetworkSettings(from plan: TunnelRoutePlan) -> NEPacketTunnelNetworkSettings {
        let tunnelSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: plan.tunnelRemoteAddress)
        tunnelSettings.mtu = NSNumber(value: plan.mtuBytes)

        let v6Addresses = plan.localOverlayIpv6Addresses.isEmpty
            ? [plan.localOverlayIpv6]
            : plan.localOverlayIpv6Addresses
        let ipv6 = NEIPv6Settings(
            addresses: v6Addresses,
            networkPrefixLengths: Array(repeating: NSNumber(value: 128), count: v6Addresses.count)
        )
        ipv6.includedRoutes = plan.includedIpv6Routes.map { route in
            if route.destinationAddress == "::" && route.networkPrefixLength == 0 {
                return NEIPv6Route.default()
            }
            return NEIPv6Route(
                destinationAddress: route.destinationAddress,
                networkPrefixLength: NSNumber(value: route.networkPrefixLength)
            )
        }
        ipv6.excludedRoutes = plan.excludedIpv6Routes.map { route in
            NEIPv6Route(
                destinationAddress: route.destinationAddress,
                networkPrefixLength: NSNumber(value: route.networkPrefixLength)
            )
        }
        tunnelSettings.ipv6Settings = ipv6

        if plan.ipv4Enabled {
            let v4Addresses: [String]
            if !plan.localCgnatIpv4Addresses.isEmpty {
                v4Addresses = plan.localCgnatIpv4Addresses
            } else if let localIpv4 = plan.localCgnatIpv4 {
                v4Addresses = [localIpv4]
            } else {
                v4Addresses = []
            }
            if !v4Addresses.isEmpty {
                let masks: [String]
                if plan.cgnatSubnetMasks.count == v4Addresses.count {
                    masks = plan.cgnatSubnetMasks
                } else if v4Addresses.count > 1 {
                    masks = Array(repeating: "255.255.255.255", count: v4Addresses.count)
                } else {
                    masks = [plan.cgnatSubnetMask]
                }
                let ipv4 = NEIPv4Settings(
                    addresses: v4Addresses,
                    subnetMasks: masks
                )
                ipv4.includedRoutes = plan.includedIpv4Routes.map { route in
                    if route.destinationAddress == "0.0.0.0" && route.subnetMask == "0.0.0.0" {
                        return NEIPv4Route.default()
                    }
                    return NEIPv4Route(destinationAddress: route.destinationAddress, subnetMask: route.subnetMask)
                }
                ipv4.excludedRoutes = plan.excludedIpv4Routes.map { route in
                    NEIPv4Route(destinationAddress: route.destinationAddress, subnetMask: route.subnetMask)
                }
                tunnelSettings.ipv4Settings = ipv4
            }
        }

        if let dnsSpec = plan.dns {
            let dns = NEDNSSettings(servers: dnsSpec.servers)
            dns.matchDomains = dnsSpec.matchDomains
            dns.searchDomains = dnsSpec.searchDomains
            dns.matchDomainsNoSearch = false
            tunnelSettings.dnsSettings = dns
        }

        return tunnelSettings
    }

    /// Convenience helper combining `buildPlan` and `buildNetworkSettings(from:)`.
    public static func buildNetworkSettings(
        settings: NcmeshSettings = .standard,
        localOverlayIpv6: String,
        localCgnatIpv4: String,
        splitDnsEnabled: Bool,
        cgnatIpv4Enabled: Bool,
        exitNodeId: String?,
        underlayExcludedIps: [String] = [],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil,
        dnsServerIpv6: String? = nil,
        dnsServerIpv4: String? = nil,
        localOverlayIpv6Addresses: [String]? = nil,
        localCgnatIpv4Addresses: [String]? = nil
    ) -> NEPacketTunnelNetworkSettings {
        let plan = buildPlan(
            settings: settings,
            localOverlayIpv6: localOverlayIpv6,
            localCgnatIpv4: localCgnatIpv4,
            splitDnsEnabled: splitDnsEnabled,
            cgnatIpv4Enabled: cgnatIpv4Enabled,
            exitNodeId: exitNodeId,
            underlayExcludedIps: underlayExcludedIps,
            overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
            ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr,
            dnsServerIpv6: dnsServerIpv6,
            dnsServerIpv4: dnsServerIpv4,
            localOverlayIpv6Addresses: localOverlayIpv6Addresses,
            localCgnatIpv4Addresses: localCgnatIpv4Addresses
        )
        return buildNetworkSettings(from: plan)
    }

    /// Multi-address convenience helper combining `buildPlan` and `buildNetworkSettings(from:)`.
    public static func buildNetworkSettings(
        settings: NcmeshSettings = .standard,
        localOverlayIpv6Addresses: [String],
        localCgnatIpv4Addresses: [String],
        splitDnsEnabled: Bool,
        cgnatIpv4Enabled: Bool,
        exitNodeId: String?,
        underlayExcludedIps: [String] = [],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil,
        dnsServerIpv6: String? = nil,
        dnsServerIpv4: String? = nil
    ) -> NEPacketTunnelNetworkSettings {
        let plan = buildPlan(
            settings: settings,
            localOverlayIpv6Addresses: localOverlayIpv6Addresses,
            localCgnatIpv4Addresses: localCgnatIpv4Addresses,
            splitDnsEnabled: splitDnsEnabled,
            cgnatIpv4Enabled: cgnatIpv4Enabled,
            exitNodeId: exitNodeId,
            underlayExcludedIps: underlayExcludedIps,
            overlayIpv6PrefixCidr: overlayIpv6PrefixCidr,
            ipv4OverlayPrefixCidr: ipv4OverlayPrefixCidr,
            dnsServerIpv6: dnsServerIpv6,
            dnsServerIpv4: dnsServerIpv4
        )
        return buildNetworkSettings(from: plan)
    }

    private static func normalizeLocalAddresses(_ explicit: [String]?, fallback: String) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        let candidates = (explicit?.isEmpty == false) ? (explicit ?? []) : [fallback]
        for raw in candidates {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }
        if result.isEmpty {
            let trimmedFallback = fallback.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedFallback.isEmpty {
                result.append(trimmedFallback)
            }
        }
        return result
    }

    /// Canonicalizes, filters, deduplicates, and sorts underlay IP literals into `(ipv4, ipv6)`.
    /// Strips IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and excludes loopback, link-local,
    /// unspecified, multicast, canonical mesh overlay addresses (`fd00::/16`, `100.64.0.0/10`),
    /// and any active dynamic overlay prefixes when provided.
    public static func partitionCanonicalUnderlayIps(
        _ rawIps: [String],
        overlayIpv6PrefixCidr: String? = nil,
        ipv4OverlayPrefixCidr: String? = nil
    ) -> (ipv4: [String], ipv6: [String]) {
        let activeOverlayV6 = overlayIpv6PrefixCidr.flatMap { parseIpv6Network($0) }
        let activeOverlayV4 = ipv4OverlayPrefixCidr.flatMap { parseIpv4Network($0) }

        var v4Set = Set<String>()
        var v6Set = Set<String>()

        for raw in rawIps {
            var candidate = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !candidate.isEmpty else { continue }
            if candidate.hasPrefix("[") && candidate.hasSuffix("]") {
                candidate = String(candidate.dropFirst().dropLast())
            }
            if let pct = candidate.firstIndex(of: "%") {
                candidate = String(candidate[..<pct])
            }

            var addr4 = in_addr()
            if candidate.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
                if let canonical = canonicalRoutableIpv4(addr4, activeOverlayV4: activeOverlayV4) {
                    v4Set.insert(canonical)
                }
                continue
            }

            var addr6 = in6_addr()
            if candidate.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
                if let mappedV4 = extractIpv4MappedAddress(addr6) {
                    if let canonical = canonicalRoutableIpv4(mappedV4, activeOverlayV4: activeOverlayV4) {
                        v4Set.insert(canonical)
                    }
                } else if let canonical = canonicalRoutableIpv6(addr6, activeOverlayV6: activeOverlayV6) {
                    v6Set.insert(canonical)
                }
            }
        }

        return (v4Set.sorted(), v6Set.sorted())
    }

    // MARK: - Private IP & CIDR Helpers

    private struct ParsedIpv4Network {
        let networkHost: UInt32
        let mask: UInt32
        let prefixLength: Int

        func contains(_ host: UInt32) -> Bool {
            (host & mask) == networkHost
        }

        func overlaps(_ other: ParsedIpv4Network) -> Bool {
            contains(other.networkHost) || other.contains(networkHost)
        }
    }

    private struct ParsedIpv6Network {
        let networkBytes: [UInt8]
        let prefixLength: Int

        func contains(_ addrBytes: [UInt8]) -> Bool {
            guard addrBytes.count == 16, networkBytes.count == 16 else { return false }
            let fullBytes = prefixLength / 8
            let remBits = prefixLength % 8
            for i in 0..<fullBytes {
                if addrBytes[i] != networkBytes[i] { return false }
            }
            if remBits > 0 && fullBytes < 16 {
                let bitMask: UInt8 = UInt8(0xFF) << UInt8(8 - remBits)
                if (addrBytes[fullBytes] & bitMask) != networkBytes[fullBytes] { return false }
            }
            return true
        }
    }

    private static func parseIpv4Network(_ cidr: String) -> ParsedIpv4Network? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefixLen = Int(parts[1]),
              (0...32).contains(prefixLen) else {
            return nil
        }
        let ipStr = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        var addr4 = in_addr()
        guard ipStr.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 else {
            return nil
        }
        let host = UInt32(bigEndian: addr4.s_addr)
        let mask: UInt32 = prefixLen == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefixLen))
        return ParsedIpv4Network(networkHost: host & mask, mask: mask, prefixLength: prefixLen)
    }

    private static func parseIpv6Network(_ cidr: String) -> ParsedIpv6Network? {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefixLen = Int(parts[1]),
              (0...128).contains(prefixLen) else {
            return nil
        }
        let ipStr = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        var addr6 = in6_addr()
        guard ipStr.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 else {
            return nil
        }
        let rawBytes = withUnsafeBytes(of: addr6) { Array($0) }
        guard rawBytes.count == 16 else { return nil }
        let fullBytes = prefixLen / 8
        let remBits = prefixLen % 8
        var masked = [UInt8](repeating: 0, count: 16)
        for i in 0..<fullBytes {
            masked[i] = rawBytes[i]
        }
        if remBits > 0 && fullBytes < 16 {
            let bitMask: UInt8 = UInt8(0xFF) << UInt8(8 - remBits)
            masked[fullBytes] = rawBytes[fullBytes] & bitMask
        }
        return ParsedIpv6Network(networkBytes: masked, prefixLength: prefixLen)
    }

    private static func formatIpv4(_ host: UInt32) -> String? {
        var addr = in_addr(s_addr: host.bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func formatIpv6(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 16 else { return nil }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dst in
            dst.copyBytes(from: bytes)
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func canonicalRoutableIpv4(_ addr: in_addr, activeOverlayV4: ParsedIpv4Network?) -> String? {
        let host = UInt32(bigEndian: addr.s_addr)
        let o0 = (host >> 24) & 0xFF
        let o1 = (host >> 16) & 0xFF
        // Skip unspecified (0.0.0.0/8), loopback (127.0.0.0/8), link-local (169.254.0.0/16),
        // canonical mesh CGNAT overlay (100.64.0.0/10), active dynamic IPv4 overlay, multicast/reserved (>=224.0.0.0).
        if o0 == 0 || o0 == 127 || o0 >= 224 { return nil }
        if o0 == 169 && o1 == 254 { return nil }
        if o0 == 100 && (64...127).contains(o1) { return nil }
        if let activeOverlayV4, activeOverlayV4.contains(host) { return nil }

        return formatIpv4(host)
    }

    private static func extractIpv4MappedAddress(_ addr6: in6_addr) -> in_addr? {
        let bytes = withUnsafeBytes(of: addr6) { Array($0) }
        guard bytes.count == 16 else { return nil }
        let isMapped = bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF
        guard isMapped else { return nil }
        let raw = (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8) | UInt32(bytes[15])
        return in_addr(s_addr: raw.bigEndian)
    }

    private static func canonicalRoutableIpv6(_ addr6: in6_addr, activeOverlayV6: ParsedIpv6Network?) -> String? {
        let bytes = withUnsafeBytes(of: addr6) { Array($0) }
        guard bytes.count == 16 else { return nil }
        // Skip unspecified (::) and loopback (::1)
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && (bytes[15] == 0 || bytes[15] == 1) { return nil }
        // Skip link-local (fe80::/10)
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return nil }
        // Skip multicast (ff00::/8)
        if bytes[0] == 0xFF { return nil }
        // Skip canonical mesh overlay ULA (fd00::/16) and active dynamic overlay prefix.
        if bytes[0] == 0xFD && bytes[1] == 0x00 { return nil }
        if let activeOverlayV6, activeOverlayV6.contains(bytes) { return nil }

        return formatIpv6(bytes)
    }
}
