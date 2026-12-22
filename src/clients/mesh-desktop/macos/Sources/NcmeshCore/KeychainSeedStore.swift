import Foundation
import LocalAuthentication
import Security

// MARK: - Keychain Backend Abstraction

public enum KeychainReadOutcome: Equatable, Sendable {
    case found(Data)
    case notFound
    case unavailable(OSStatus)
}

public enum KeychainWriteOutcome: Equatable, Sendable {
    case saved
    case unavailable(OSStatus)
}

public protocol KeychainSeedBackend: Sendable {
    func readSeed(service: String, account: String) -> KeychainReadOutcome
    func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome
    @discardableResult
    func deleteSeed(service: String, account: String) -> Bool
}

/// Live macOS Keychain backend using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// and `kSecAttrSynchronizable = false` so the 32-byte `.crypto_seed` never leaves the device
/// via iCloud Keychain.
public struct SecurityKeychainBackend: KeychainSeedBackend, Sendable {
    public init() {}

    public func readSeed(service: String, account: String) -> KeychainReadOutcome {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any,
            kSecReturnData: kCFBooleanTrue as Any,
            kSecMatchLimit: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            if let data = result as? Data {
                return .found(data)
            }
            return .notFound
        case errSecItemNotFound:
            return .notFound
        default:
            return .unavailable(status)
        }
    }

    public func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
        let lookup: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any
        ]
        let attributes: [CFString: Any] = [
            kSecValueData: seed,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(lookup as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return .saved
        }
        if updateStatus != errSecItemNotFound {
            return .unavailable(updateStatus)
        }

        var addQuery = lookup
        addQuery[kSecValueData] = seed
        addQuery[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return .saved
        }
        return .unavailable(addStatus)
    }

    @discardableResult
    public func deleteSeed(service: String, account: String) -> Bool {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: kCFBooleanFalse as Any
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

// MARK: - Keychain Seed Store

public enum KeychainSeedPosture: Equatable, Sendable {
    case protectedInKeychain
    case diskOnlyFallback(reason: String)

    public var isKeychainProtected: Bool {
        if case .protectedInKeychain = self { return true }
        return false
    }

    public func displayLabel(fallbackLabel: String) -> String {
        switch self {
        case .protectedInKeychain:
            return "Keychain (ThisDeviceOnly)"
        case .diskOnlyFallback:
            return fallbackLabel
        }
    }
}

/// Synchronizes `<seedDir>/.crypto_seed` with the local macOS Keychain (`ThisDeviceOnly`)
/// and excludes the state/seed directories from Time Machine backups.
public final class KeychainSeedStore: Sendable {
    private let settings: NcmeshSettings
    private let backend: any KeychainSeedBackend

    public init(
        settings: NcmeshSettings = .standard,
        backend: any KeychainSeedBackend = SecurityKeychainBackend()
    ) {
        self.settings = settings
        self.backend = backend
    }

    /// Marks `url` as excluded from Time Machine / iCloud device backups (`isExcludedFromBackup = true`).
    public static func excludeDirectoryFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    /// Synchronizes `.crypto_seed` between `seedDir` (or `stateDir`) and the local macOS Keychain.
    ///
    /// - If Keychain holds a valid 32-byte seed and disk does not, hydrates `0600` `.crypto_seed`
    ///   before `ncmesh-vpn-core` opens `DurableStore`.
    /// - If disk holds a valid 32-byte seed and Keychain does not, seals it into Keychain
    ///   (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, non-synchronizable).
    /// - Only returns `.protectedInKeychain` when Keychain storage is actually verified.
    public func syncSeed(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        let effectiveSeedDir = seedDir ?? stateDir
        Self.excludeDirectoryFromBackup(stateDir)
        Self.excludeDirectoryFromBackup(effectiveSeedDir)

        let sec = settings.identitySecurity
        let diskSeed = readRegularSeed(in: effectiveSeedDir)
        let kcOutcome = backend.readSeed(service: sec.keychainServiceName, account: sec.keychainAccountName)

        switch kcOutcome {
        case let .found(kcSeed) where kcSeed.count == sec.seedByteLength:
            if diskSeed == nil {
                do {
                    try writeSeedAtomically(kcSeed, to: effectiveSeedDir)
                    return .protectedInKeychain
                } catch {
                    return .diskOnlyFallback(reason: "Failed to hydrate .crypto_seed from Keychain")
                }
            }
            if diskSeed == kcSeed {
                return .protectedInKeychain
            }
            // Disk holds a newer or explicitly replaced seed — sync Keychain to match disk.
            return persistSeedToKeychain(diskSeed!)

        case .found:
            // Unexpected length in Keychain — replace if disk has a valid seed.
            if let diskSeed {
                return persistSeedToKeychain(diskSeed)
            }
            return .diskOnlyFallback(reason: "Keychain seed length mismatch")

        case .notFound:
            if let diskSeed {
                return persistSeedToKeychain(diskSeed)
            }
            return .diskOnlyFallback(reason: "Identity seed not generated yet")

        case let .unavailable(status):
            return .diskOnlyFallback(reason: "Keychain unavailable (OSStatus \(status))")
        }
    }

    /// Saves the current `<seedDir>/.crypto_seed` directly into Keychain after an explicit
    /// user import or identity generation.
    public func saveDiskSeedToKeychain(stateDir: URL, seedDir: URL? = nil) -> KeychainSeedPosture {
        let effectiveSeedDir = seedDir ?? stateDir
        Self.excludeDirectoryFromBackup(stateDir)
        Self.excludeDirectoryFromBackup(effectiveSeedDir)

        guard let diskSeed = readRegularSeed(in: effectiveSeedDir) else {
            return .diskOnlyFallback(reason: "No 32-byte .crypto_seed on disk")
        }
        return persistSeedToKeychain(diskSeed)
    }

    // MARK: - Private Helpers

    private func persistSeedToKeychain(_ seed: Data) -> KeychainSeedPosture {
        let sec = settings.identitySecurity
        switch backend.writeSeed(seed, service: sec.keychainServiceName, account: sec.keychainAccountName) {
        case .saved:
            return .protectedInKeychain
        case let .unavailable(status):
            return .diskOnlyFallback(reason: "Keychain write unavailable (OSStatus \(status))")
        }
    }

    private func readRegularSeed(in directory: URL) -> Data? {
        let sec = settings.identitySecurity
        let path = directory.appendingPathComponent(sec.seedFilename)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path.path),
              let fileType = attrs[.type] as? FileAttributeType,
              fileType == .typeRegular,
              let size = attrs[.size] as? NSNumber,
              size.intValue == sec.seedByteLength else {
            return nil
        }
        guard let data = try? Data(contentsOf: path), data.count == sec.seedByteLength else {
            return nil
        }
        return data
    }

    private func writeSeedAtomically(_ seed: Data, to directory: URL) throws {
        let sec = settings.identitySecurity
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        try? fm.setAttributes(
            [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
            ofItemAtPath: directory.path
        )
        let target = directory.appendingPathComponent(sec.seedFilename)
        let tmp = directory.appendingPathComponent(".crypto_seed.\(UUID().uuidString).tmp")
        do {
            try seed.write(to: tmp, options: [])
            try fm.setAttributes([.posixPermissions: sec.seedFilePosixPermissions], ofItemAtPath: tmp.path)
            if fm.fileExists(atPath: target.path) {
                _ = try fm.replaceItemAt(target, withItemAt: tmp)
            } else {
                try fm.moveItem(at: tmp, to: target)
            }
            try? fm.setAttributes([.posixPermissions: sec.seedFilePosixPermissions], ofItemAtPath: target.path)
        } catch {
            try? fm.removeItem(at: tmp)
            throw error
        }
    }
}

// MARK: - Touch ID / macOS Device Owner Authentication

public enum BiometricAuthResult: Equatable, Sendable {
    case authenticated
    case cancelled
    case failed(String)
}

public protocol BiometricAuthorizing: Sendable {
    func authenticate(reason: String) async -> BiometricAuthResult
}

/// Live macOS `LAContext` authorizer supporting Touch ID, Apple Watch, and login password fallback.
public struct LocalAuthenticationAuthorizer: BiometricAuthorizing, Sendable {
    public init() {}

    public func authenticate(reason: String) async -> BiometricAuthResult {
        await withCheckedContinuation { continuation in
            let context = LAContext()
            var authError: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
                let message = authError?.localizedDescription ?? "Device authentication is unavailable."
                continuation.resume(returning: .failed(message))
                return
            }

            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: .authenticated)
                    return
                }
                if let laError = error as? LAError,
                   laError.code == .userCancel || laError.code == .appCancel || laError.code == .systemCancel {
                    continuation.resume(returning: .cancelled)
                    return
                }
                let message = error?.localizedDescription ?? "Authentication failed."
                continuation.resume(returning: .failed(message))
            }
        }
    }
}
