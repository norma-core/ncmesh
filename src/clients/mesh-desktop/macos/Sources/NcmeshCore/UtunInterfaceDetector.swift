import Darwin
import Foundation

/// Safe, alignment-free Darwin `getifaddrs` helper that locates the live macOS interface name
/// (e.g., `"utun9"`) carrying a given overlay IPv6 or IPv4 address using bounded BSD `sa_len`
/// byte-slice decoding (zero unaligned sockaddr pointer casts).
public enum UtunInterfaceDetector {
    public enum DecodedAddress: Equatable, Hashable, Sendable {
        /// Canonical 4-byte big-endian IPv4 address.
        case ipv4(Data)
        /// Canonical 16-byte big-endian IPv6 address.
        case ipv6(Data)
    }

    public struct InterfaceAddressEntry: Equatable, Sendable {
        public let name: String
        public let address: DecodedAddress

        public init(name: String, address: DecodedAddress) {
            self.name = name
            self.address = address
        }
    }

    /// Queries the live OS interface list via `getifaddrs` and returns the interface name
    /// carrying `matchingIpv6` (preferred) or `matchingIpv4`. Prefers `utun*` interfaces
    /// when multiple interfaces share an address.
    public static func findInterfaceName(
        matchingIpv6: String?,
        matchingIpv4: String? = nil
    ) -> String? {
        let entries = enumerateSystemInterfaceAddresses()
        return findInterfaceName(
            in: entries,
            matchingIpv6: matchingIpv6,
            matchingIpv4: matchingIpv4
        )
    }

    /// Pure selection helper over pre-decoded interface entries (for deterministic unit testing).
    public static func findInterfaceName(
        in entries: [InterfaceAddressEntry],
        matchingIpv6: String?,
        matchingIpv4: String? = nil
    ) -> String? {
        if let targetV6 = parseIpv6Bytes(matchingIpv6) {
            let matches = entries.filter { $0.address == .ipv6(targetV6) }.map(\.name)
            if let utunMatch = matches.first(where: { $0.hasPrefix("utun") }) {
                return utunMatch
            }
            if let first = matches.first {
                return first
            }
        }

        if let targetV4 = parseIpv4Bytes(matchingIpv4) {
            let matches = entries.filter { $0.address == .ipv4(targetV4) }.map(\.name)
            if let utunMatch = matches.first(where: { $0.hasPrefix("utun") }) {
                return utunMatch
            }
            if let first = matches.first {
                return first
            }
        }

        return nil
    }

    /// Enumerates all IPv4/IPv6 interface addresses on the current host safely via `getifaddrs`.
    public static func enumerateSystemInterfaceAddresses() -> [InterfaceAddressEntry] {
        var ifaddrsHead: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsHead) == 0, let head = ifaddrsHead else {
            return []
        }
        defer { freeifaddrs(head) }

        var results: [InterfaceAddressEntry] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }

            guard let namePtr = entry.pointee.ifa_name,
                  let addrPtr = entry.pointee.ifa_addr else {
                continue
            }

            let rawPtr = UnsafeRawPointer(addrPtr)
            let saLen = Int(rawPtr.load(fromByteOffset: 0, as: UInt8.self))
            guard saLen >= 2 else { continue }

            let slice = UnsafeRawBufferPointer(start: rawPtr, count: saLen)
            if let decoded = decodeSockaddrBytes(slice) {
                let ifName = String(cString: namePtr)
                if !ifName.isEmpty {
                    results.append(InterfaceAddressEntry(name: ifName, address: decoded))
                }
            }
        }
        return results
    }

    /// Safely decodes a BSD `sockaddr` byte buffer bounded by `sa_len` without unaligned casts.
    public static func decodeSockaddrBytes(_ bytes: Data) -> DecodedAddress? {
        bytes.withUnsafeBytes { rawBuf in
            decodeSockaddrBytes(rawBuf)
        }
    }

    /// Safely decodes a BSD `sockaddr` raw buffer bounded by `sa_len` without unaligned casts.
    public static func decodeSockaddrBytes(_ bytes: UnsafeRawBufferPointer) -> DecodedAddress? {
        guard bytes.count >= 2 else { return nil }
        let saLen = Int(bytes[0])
        let saFamily = Int32(bytes[1])
        guard saLen >= 2, saLen <= bytes.count else { return nil }

        switch saFamily {
        case AF_INET:
            let needed = MemoryLayout<sockaddr_in>.size
            guard saLen >= needed else { return nil }
            var sin = sockaddr_in()
            withUnsafeMutableBytes(of: &sin) { dst in
                dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes[0..<needed]))
            }
            var addr = sin.sin_addr
            let addrBytes = withUnsafeBytes(of: &addr) { Data($0) }
            guard addrBytes.count == 4 else { return nil }
            return .ipv4(addrBytes)

        case AF_INET6:
            let needed = MemoryLayout<sockaddr_in6>.size
            guard saLen >= needed else { return nil }
            var sin6 = sockaddr_in6()
            withUnsafeMutableBytes(of: &sin6) { dst in
                dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes[0..<needed]))
            }
            var addr = sin6.sin6_addr
            var addrBytes = withUnsafeBytes(of: &addr) { Data($0) }
            guard addrBytes.count == 16 else { return nil }
            // Clear BSD KAME embedded scope ID in bytes 2..3 for link-local IPv6 (fe80::/10).
            if addrBytes[0] == 0xFE && (addrBytes[1] & 0xC0) == 0x80 {
                addrBytes[2] = 0
                addrBytes[3] = 0
            }
            return .ipv6(addrBytes)

        default:
            return nil
        }
    }

    public static func parseIpv4Bytes(_ raw: String?) -> Data? {
        guard let cleaned = sanitizeIpString(raw) else { return nil }
        var addr = in_addr()
        let ok = cleaned.withCString { inet_pton(AF_INET, $0, &addr) }
        guard ok == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    public static func parseIpv6Bytes(_ raw: String?) -> Data? {
        guard let cleaned = sanitizeIpString(raw) else { return nil }
        var addr = in6_addr()
        let ok = cleaned.withCString { inet_pton(AF_INET6, $0, &addr) }
        guard ok == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    private static func sanitizeIpString(_ raw: String?) -> String? {
        guard var value = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else {
            return nil
        }
        if value.hasPrefix("[") && value.hasSuffix("]") {
            value = String(value.dropFirst().dropLast())
        }
        if let pct = value.firstIndex(of: "%") {
            value = String(value[..<pct])
        }
        if let slash = value.firstIndex(of: "/") {
            value = String(value[..<slash])
        }
        let lower = value.lowercased()
        if lower.isEmpty || lower == "unavailable" || lower == "disabled" || lower == "—" {
            return nil
        }
        return value
    }
}
