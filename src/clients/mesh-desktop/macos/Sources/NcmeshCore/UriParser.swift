import Foundation

/// Pure pairing URI parser, secret redactor, and Rust FFI preview adapter.
/// Guarantees private 0.1.5 permanent credentials and `?query` secrets never leak into logs or diagnostics.
public enum UriParser {
    /// Redacts 0.1.5 permanent private addresses and `?query` payloads while preserving `#fragment`.
    public static func redactUriSecrets(_ raw: String, settings: NcmeshSettings = .standard) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let maxPublicLen = settings.publicNodeIdMaxLength()
        let prefixLen = settings.redactedIdPrefixLength()

        // Split off #fragment first so it is always preserved.
        let beforeFragment: Substring
        let fragmentSuffix: String
        if let hashIdx = trimmed.firstIndex(of: "#") {
            beforeFragment = trimmed[..<hashIdx]
            fragmentSuffix = String(trimmed[hashIdx...])
        } else {
            beforeFragment = trimmed[...]
            fragmentSuffix = ""
        }

        // Split off ?query and redact any query payload.
        let beforeQuery: Substring
        let querySuffix: String
        if let qIdx = beforeFragment.firstIndex(of: "?") {
            beforeQuery = beforeFragment[..<qIdx]
            querySuffix = "?[REDACTED]"
        } else {
            beforeQuery = beforeFragment
            querySuffix = ""
        }

        guard beforeQuery.hasPrefix("ncmesh://") else {
            return "\(beforeQuery)\(querySuffix)\(fragmentSuffix)"
        }

        let authority = beforeQuery.dropFirst("ncmesh://".count)
        let identityPart: Substring
        let relaySuffix: String
        if let atIdx = authority.firstIndex(of: "@") {
            identityPart = authority[..<atIdx]
            relaySuffix = String(authority[atIdx...])
        } else {
            identityPart = authority
            relaySuffix = ""
        }

        // Redact 0.1.5 permanent private addresses (> 96 chars) or explicit priv_ secrets.
        let redactedIdentity: String
        if identityPart.count > maxPublicLen || identityPart.hasPrefix("priv_") {
            let body = identityPart.hasPrefix("priv_")
                ? identityPart.dropFirst("priv_".count)
                : identityPart
            let cleanPrefix = String(body.prefix(prefixLen))
            redactedIdentity = "priv_\(cleanPrefix)..."
        } else {
            redactedIdentity = String(identityPart)
        }

        return "ncmesh://\(redactedIdentity)\(relaySuffix)\(querySuffix)\(fragmentSuffix)"
    }

    /// Pure Swift parser for preview mode and offline fallback.
    public static func parsePairingUri(_ raw: String, settings: NcmeshSettings = .standard) -> ParsedPairingUri {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let maxPublicLen = settings.publicNodeIdMaxLength()
        guard trimmed.hasPrefix("ncmesh://") else {
            return ParsedPairingUri(
                isValid: false,
                errorMessage: "Must start with ncmesh://",
                peerName: "",
                peerId: "",
                isPermanentPrivate: false,
                embeddedRelay: "",
                hasQuerySecrets: trimmed.contains("?"),
                redactedUri: redactUriSecrets(trimmed, settings: settings)
            )
        }

        let afterScheme = String(trimmed.dropFirst("ncmesh://".count))
        let hasQuery = trimmed.contains("?")

        let fragmentRaw: String
        if let hashIdx = afterScheme.firstIndex(of: "#") {
            fragmentRaw = String(afterScheme[afterScheme.index(after: hashIdx)...])
        } else {
            fragmentRaw = ""
        }

        let cleanedFragment = fragmentRaw.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        let peerId = (cleanedFragment.isEmpty ? "unnamed-peer" : cleanedFragment).lowercased()
        let peerName = peerId.hasSuffix(".mesh") ? peerId : "\(peerId).mesh"

        // Extract relay authority after '@' up to '?' or '#'
        let bodyBeforeFragment: String
        if let hashIdx = afterScheme.firstIndex(of: "#") {
            bodyBeforeFragment = String(afterScheme[..<hashIdx])
        } else {
            bodyBeforeFragment = afterScheme
        }
        let bodyBeforeQuery: String
        if let qIdx = bodyBeforeFragment.firstIndex(of: "?") {
            bodyBeforeQuery = String(bodyBeforeFragment[..<qIdx])
        } else {
            bodyBeforeQuery = bodyBeforeFragment
        }

        let embeddedRelay: String
        if let atIdx = bodyBeforeQuery.firstIndex(of: "@") {
            let candidate = String(bodyBeforeQuery[bodyBeforeQuery.index(after: atIdx)...])
            embeddedRelay = candidate.isEmpty ? "Uses your configured relays / direct" : candidate
        } else {
            embeddedRelay = "Uses your configured relays / direct"
        }

        let identityPart: String
        if let atIdx = bodyBeforeQuery.firstIndex(of: "@") {
            identityPart = String(bodyBeforeQuery[..<atIdx])
        } else {
            identityPart = bodyBeforeQuery
        }
        let isPermanentPrivate = identityPart.count > maxPublicLen || identityPart.hasPrefix("priv_")

        guard !identityPart.isEmpty else {
            return ParsedPairingUri(
                isValid: false,
                errorMessage: "Missing peer identity after ncmesh://",
                peerName: peerName,
                peerId: peerId,
                isPermanentPrivate: isPermanentPrivate,
                embeddedRelay: embeddedRelay,
                hasQuerySecrets: hasQuery,
                redactedUri: redactUriSecrets(trimmed, settings: settings)
            )
        }

        return ParsedPairingUri(
            isValid: true,
            errorMessage: nil,
            peerName: peerName,
            peerId: peerId,
            isPermanentPrivate: isPermanentPrivate,
            embeddedRelay: embeddedRelay,
            hasQuerySecrets: hasQuery,
            redactedUri: redactUriSecrets(trimmed, settings: settings)
        )
    }

    /// Maps a Rust `VpnUriPreviewPayload` into `ParsedPairingUri`.
    public static func fromFfiPreview(_ payload: VpnUriPreviewPayload) -> ParsedPairingUri {
        let embedded: String
        if let relay = payload.embeddedRelay, !relay.isEmpty {
            embedded = relay
        } else {
            embedded = "Uses your configured relays / direct"
        }
        let peerId = payload.peerName ?? payload.shortId ?? ""
        let fqdn = payload.fqdn ?? (peerId.isEmpty ? "" : "\(peerId).mesh")
        return ParsedPairingUri(
            isValid: payload.valid,
            errorMessage: payload.error,
            peerName: fqdn,
            peerId: peerId,
            shortId: payload.shortId,
            overlayIpv6: payload.overlayIpv6,
            cgnatIpv4: payload.cgnatIpv4,
            isPermanentPrivate: payload.isPermanentPrivate,
            embeddedRelay: embedded,
            hasQuerySecrets: payload.hasQueryParams,
            redactedUri: payload.redactedUri
        )
    }

    /// Parses a URI using the stateless Rust FFI preview in live/extension modes, or pure Swift in preview mode.
    public static func parse(
        _ raw: String,
        useFfiPreview: Bool,
        settings: NcmeshSettings = .standard,
        ffiPreviewProvider: (String) throws -> VpnUriPreviewPayload = VpnFFIBridge.parseUriPreview
    ) -> ParsedPairingUri {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if useFfiPreview, let payload = try? ffiPreviewProvider(trimmed) {
            return fromFfiPreview(payload)
        }
        return parsePairingUri(trimmed, settings: settings)
    }
}
