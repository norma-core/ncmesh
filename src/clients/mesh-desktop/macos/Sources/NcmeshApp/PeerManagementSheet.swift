import NcmeshCore
import SwiftUI

// MARK: - Rename Peer Sheet

struct RenamePeerSheet: View {
    let peer: PeerItem
    let maxNameLength: Int
    let onRename: (String) -> Void
    let onCancel: () -> Void

    @State private var draftName: String
    @FocusState private var isFieldFocused: Bool

    init(
        peer: PeerItem,
        initialName: String? = nil,
        maxNameLength: Int = NcmeshSettings.standard.maxNodeNameLength(),
        onRename: @escaping (String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.peer = peer
        self.maxNameLength = max(1, maxNameLength)
        self.onRename = onRename
        self.onCancel = onCancel
        let baseName = initialName ?? (peer.slug.isEmpty ? peer.name : peer.slug)
        _draftName = State(initialValue: Self.stripMeshSuffix(baseName))
    }

    private static func stripMeshSuffix(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasSuffix(".mesh") {
            return String(trimmed.dropLast(5))
        }
        return trimmed
    }

    private var trimmedName: String {
        draftName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var strippedName: String {
        Self.stripMeshSuffix(trimmedName)
    }

    private var validationError: String? {
        guard !trimmedName.isEmpty else { return nil }
        let label = strippedName
        if label.isEmpty {
            return "Enter a hostname label before .mesh."
        }
        if label.count > maxNameLength {
            return "Peer name must be at most \(maxNameLength) characters."
        }
        let allValidChars = label.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x30 && scalar.value <= 0x39)      // 0-9
                || (scalar.value >= 0x41 && scalar.value <= 0x5A) // A-Z
                || (scalar.value >= 0x61 && scalar.value <= 0x7A) // a-z
                || scalar.value == 0x2D                           // -
                || scalar.value == 0x5F                           // _
        }
        if !allValidChars {
            return "Use only ASCII letters, digits, hyphens (-), or underscores (_)."
        }
        let trimmedHyphens = label.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        if trimmedHyphens.isEmpty {
            return "Peer name must contain at least one letter, digit, or underscore."
        }
        return nil
    }

    private var sanitizedSubmissionName: String {
        strippedName
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
    }

    private var canSubmit: Bool {
        !trimmedName.isEmpty && validationError == nil && !sanitizedSubmissionName.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space20) {
            VStack(alignment: .leading, spacing: 4) {
                EyebrowLabel("Peer Management")

                Text("Rename Peer")
                    .font(DS.Typography.sectionTitle)
                    .tracking(-0.45)
                    .foregroundStyle(DS.Colors.primaryText)

                Text("Updates the local name and *.mesh split-DNS label for \(peer.shortId).")
                    .font(DS.Typography.uiBody)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HairlineDivider(subtle: true)

            VStack(alignment: .leading, spacing: DS.space8) {
                EyebrowLabel("Peer Name")

                TextField("e.g. dev-workstation", text: $draftName)
                    .textFieldStyle(.plain)
                    .font(DS.Typography.uiMono)
                    .focused($isFieldFocused)
                    .padding(.horizontal, DS.space12)
                    .padding(.vertical, 10)
                    .background(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .fill(DS.Colors.inputBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                            .strokeBorder(validationError == nil ? DS.Colors.border : DS.Colors.error, lineWidth: 1)
                    )
                    .onSubmit {
                        submit()
                    }

                if let error = validationError {
                    Text(error)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Text("Current: \(peer.name) · \(peer.ipv6)")
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            HairlineDivider(subtle: true)

            HStack(spacing: DS.space12) {
                Spacer()

                Button("Cancel") {
                    onCancel()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .keyboardShortcut(.cancelAction)

                Button("Save Name") {
                    submit()
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(!canSubmit)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(DS.space24)
        .frame(width: 420)
        .background(DS.Colors.card)
        .onAppear {
            isFieldFocused = true
        }
    }

    private func submit() {
        guard canSubmit else { return }
        onRename(sanitizedSubmissionName)
    }
}

// MARK: - Unpair Peer Confirmation Dialog

struct RemovePeerConfirmationModifier: ViewModifier {
    @Binding var peerToRemove: PeerItem?
    let onConfirm: (PeerItem) -> Void

    private var isPresented: Binding<Bool> {
        Binding(
            get: { peerToRemove != nil },
            set: { presented in
                if !presented {
                    peerToRemove = nil
                }
            }
        )
    }

    func body(content: Content) -> some View {
        content.confirmationDialog(
            "Remove \(peerToRemove?.name ?? "Peer")?",
            isPresented: isPresented,
            titleVisibility: .visible,
            presenting: peerToRemove
        ) { peer in
            Button("Remove Peer", role: .destructive) {
                peerToRemove = nil
                onConfirm(peer)
            }
            Button("Cancel", role: .cancel) {
                peerToRemove = nil
            }
        } message: { peer in
            Text(
                "Unpairing closes the active session with \(peer.name) (\(peer.shortId)) and removes its contact record. Anti-replay sequence and floor state remain preserved on disk."
            )
        }
    }
}

extension View {
    func removePeerConfirmation(
        peer: Binding<PeerItem?>,
        onConfirm: @escaping (PeerItem) -> Void
    ) -> some View {
        modifier(RemovePeerConfirmationModifier(peerToRemove: peer, onConfirm: onConfirm))
    }
}
