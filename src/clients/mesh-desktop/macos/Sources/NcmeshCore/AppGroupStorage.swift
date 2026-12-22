import Foundation
import Security

/// Resolved storage directories for `ncmesh-vpn-core` durable state and private identity seed.
public struct ResolvedStorageDirectories: Equatable, Sendable {
    public let rootDir: URL
    public let stateDir: URL
    public let seedDir: URL
    public let usedAppGroup: Bool
    public let resolvedAppGroupIdentifier: String?

    public init(
        rootDir: URL,
        stateDir: URL,
        seedDir: URL,
        usedAppGroup: Bool,
        resolvedAppGroupIdentifier: String?
    ) {
        self.rootDir = rootDir
        self.stateDir = stateDir
        self.seedDir = seedDir
        self.usedAppGroup = usedAppGroup
        self.resolvedAppGroupIdentifier = resolvedAppGroupIdentifier
    }
}

/// Resolves macOS App Group container paths cleanly for both signed System Extension builds
/// (`$(TeamIdentifierPrefix)group.net.normacore.ncmesh.desktop`) and unsigned local dev builds
/// (falling back to `NcmeshSettings.defaultStateDirectoryURL()`).
public enum AppGroupStorage {
    public typealias ContainerURLProvider = @Sendable (String) -> URL?

    /// Normalizes a Team ID prefix (e.g. `"ABCD123456"` or `"ABCD123456."`) and combines it
    /// with the base App Group identifier. Rejects unexpanded Xcode placeholders like `$(TeamIdentifierPrefix)`.
    public static func normalizedAppGroupIdentifier(
        baseGroupIdentifier: String,
        teamIdPrefix: String?
    ) -> String {
        let base = baseGroupIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let cleanPrefix = sanitizeTeamPrefix(teamIdPrefix) else {
            return base
        }
        if base.hasPrefix(cleanPrefix) {
            return base
        }
        return "\(cleanPrefix)\(base)"
    }

    /// Builds ordered candidate App Group identifiers to probe against `FileManager.containerURL`,
    /// preferring explicit overrides, then signed entitlements, then Info.plist Team ID prefixes,
    /// and finally the bare base group identifier.
    public static func candidateAppGroupIdentifiers(
        baseGroupIdentifier: String,
        teamIdPrefixOverride: String? = nil,
        entitledAppGroups: [String]? = nil,
        infoDictionary: [String: Any]? = Bundle.main.infoDictionary
    ) -> [String] {
        let base = baseGroupIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !base.isEmpty else { return [] }

        var candidates: [String] = []
        func appendUnique(_ value: String) {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.contains("$("), !candidates.contains(trimmed) else { return }
            candidates.append(trimmed)
        }

        if let explicitPrefix = sanitizeTeamPrefix(teamIdPrefixOverride) {
            appendUnique(normalizedAppGroupIdentifier(baseGroupIdentifier: base, teamIdPrefix: explicitPrefix))
        }

        let groups = entitledAppGroups ?? readEntitledAppGroups()
        var matchedEntitledGroups: [String] = []
        for entry in groups {
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.contains("$(") else { continue }
            if trimmed == base || trimmed.hasSuffix(".\(base)") {
                matchedEntitledGroups.append(trimmed)
                appendUnique(trimmed)
            }
        }

        // When signed with entitled App Groups, never probe the unprefixed base group
        // (avoids App Sandbox denial log noise).
        if matchedEntitledGroups.isEmpty {
            if let derivedPrefix = deriveTeamIdPrefix(infoDictionary: infoDictionary, entitledAppGroups: groups) {
                appendUnique(normalizedAppGroupIdentifier(baseGroupIdentifier: base, teamIdPrefix: derivedPrefix))
            }
            appendUnique(base)
        }
        return candidates
    }

    /// Derives a sanitized Team ID prefix (ending in `"."`) from Info.plist keys, `NEMachServiceName`,
    /// or code-signing entitlements when available.
    public static func deriveTeamIdPrefix(
        infoDictionary: [String: Any]? = Bundle.main.infoDictionary,
        entitledAppGroups: [String]? = nil
    ) -> String? {
        if let dict = infoDictionary {
            for key in ["TeamIdentifierPrefix", "AppIdentifierPrefix", "NcmeshTeamIdentifierPrefix"] {
                if let raw = dict[key] as? String, let clean = sanitizeTeamPrefix(raw) {
                    return clean
                }
            }
            if let neDict = dict["NetworkExtension"] as? [String: Any],
               let machName = neDict["NEMachServiceName"] as? String,
               let extracted = extractTeamPrefix(fromPrefixedIdentifier: machName) {
                return extracted
            }
        }

        let groups = entitledAppGroups ?? readEntitledAppGroups()
        for entry in groups {
            if let extracted = extractTeamPrefix(fromPrefixedIdentifier: entry) {
                return extracted
            }
        }

        if let codeTeamId = readSigningTeamIdentifier(), let clean = sanitizeTeamPrefix(codeTeamId) {
            return clean
        }

        return nil
    }

    /// Resolves the root, `state/`, and `seed/` directories without creating them on disk.
    public static func resolveDirectories(
        settings: NcmeshSettings = .standard,
        teamIdPrefixOverride: String? = nil,
        entitledAppGroups: [String]? = nil,
        infoDictionary: [String: Any]? = Bundle.main.infoDictionary,
        containerURLProvider: ContainerURLProvider = { identifier in
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier)
        }
    ) -> ResolvedStorageDirectories {
        let candidates = candidateAppGroupIdentifiers(
            baseGroupIdentifier: settings.bundle.appGroupIdentifier,
            teamIdPrefixOverride: teamIdPrefixOverride,
            entitledAppGroups: entitledAppGroups,
            infoDictionary: infoDictionary
        )

        for candidate in candidates {
            if let containerURL = containerURLProvider(candidate) {
                let root = containerURL.appendingPathComponent(settings.bundle.stateDirectoryName, isDirectory: true)
                return ResolvedStorageDirectories(
                    rootDir: root,
                    stateDir: root.appendingPathComponent("state", isDirectory: true),
                    seedDir: root.appendingPathComponent("seed", isDirectory: true),
                    usedAppGroup: true,
                    resolvedAppGroupIdentifier: candidate
                )
            }
        }

        let fallbackRoot = settings.defaultStateDirectoryURL()
        return ResolvedStorageDirectories(
            rootDir: fallbackRoot,
            stateDir: fallbackRoot.appendingPathComponent("state", isDirectory: true),
            seedDir: fallbackRoot.appendingPathComponent("seed", isDirectory: true),
            usedAppGroup: false,
            resolvedAppGroupIdentifier: nil
        )
    }

    /// Resolves and ensures `state/` and `seed/` directories exist with `0o700` permissions on `seed/`.
    public static func prepareDirectories(
        settings: NcmeshSettings = .standard,
        teamIdPrefixOverride: String? = nil,
        entitledAppGroups: [String]? = nil,
        infoDictionary: [String: Any]? = Bundle.main.infoDictionary,
        containerURLProvider: ContainerURLProvider = { identifier in
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier)
        },
        fileManager: FileManager = .default
    ) throws -> ResolvedStorageDirectories {
        let resolved = resolveDirectories(
            settings: settings,
            teamIdPrefixOverride: teamIdPrefixOverride,
            entitledAppGroups: entitledAppGroups,
            infoDictionary: infoDictionary,
            containerURLProvider: containerURLProvider
        )
        try fileManager.createDirectory(at: resolved.stateDir, withIntermediateDirectories: true)
        try fileManager.createDirectory(at: resolved.seedDir, withIntermediateDirectories: true)
        try? fileManager.setAttributes(
            [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
            ofItemAtPath: resolved.seedDir.path
        )
        KeychainSeedStore.excludeDirectoryFromBackup(resolved.stateDir)
        KeychainSeedStore.excludeDirectoryFromBackup(resolved.seedDir)
        return resolved
    }

    // MARK: - Private Helpers

    private static func sanitizeTeamPrefix(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("$(") else { return nil }
        let core = trimmed.hasSuffix(".") ? String(trimmed.dropLast()) : trimmed
        guard !core.isEmpty, core.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            return nil
        }
        return "\(core)."
    }

    private static func extractTeamPrefix(fromPrefixedIdentifier identifier: String) -> String? {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.contains("$("),
              let dotIndex = trimmed.firstIndex(of: ".") else {
            return nil
        }
        let candidate = String(trimmed[..<dotIndex])
        // Apple Team IDs are 10 uppercase alphanumeric characters.
        guard candidate.count == NcmeshSettings.standard.bundle.appleTeamIdLength,
              candidate.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) else {
            return nil
        }
        return "\(candidate)."
    }

    private static func readEntitledAppGroups() -> [String] {
        guard let task = SecTaskCreateFromSelf(nil) else { return [] }
        guard let value = SecTaskCopyValueForEntitlement(
            task,
            "com.apple.security.application-groups" as CFString,
            nil
        ) else {
            return []
        }
        return (value as? [String]) ?? []
    }

    private static func readSigningTeamIdentifier() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let selfCode = code else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess,
              let staticRef = staticCode else {
            return nil
        }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(staticRef, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else {
            return nil
        }
        return info[kSecCodeInfoTeamIdentifier as String] as? String
    }
}
