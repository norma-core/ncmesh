import NcmeshCore
import SwiftUI

struct LiveEventsView: View {
    @Bindable var store: VpnStore

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space24) {
            HStack(alignment: .center, spacing: DS.space16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Live Events")
                        .font(DS.Typography.sectionTitle)
                        .tracking(-0.45)
                        .foregroundStyle(DS.Colors.primaryText)

                    (
                        Text("Streamed via ")
                            .font(DS.Typography.uiBody)
                        + Text("MeshService::start_observed")
                            .font(DS.Typography.uiMono)
                        + Text(" (isolated from data bursts).")
                            .font(DS.Typography.uiBody)
                    )
                    .foregroundStyle(DS.Colors.secondaryText)
                }

                Spacer(minLength: DS.space12)

                segmentedFilterControl
            }

            VStack(spacing: 0) {
                HairlineDivider()

                if store.filteredEvents.isEmpty {
                    Text("No events matching \"\(store.eventFilter.title)\".")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, DS.space32)
                } else {
                    ForEach(Array(store.filteredEvents.enumerated()), id: \.element.id) { index, event in
                        if index > 0 {
                            HairlineDivider(subtle: true)
                        }
                        eventRow(event)
                    }
                }

                HairlineDivider()
            }
        }
    }

    private var segmentedFilterControl: some View {
        HStack(spacing: 4) {
            ForEach(EventFilter.allCases) { filter in
                let isSelected = store.eventFilter == filter
                Button {
                    store.eventFilter = filter
                } label: {
                    Text(filter.title)
                        .font(DS.Typography.metaMedium)
                        .foregroundStyle(isSelected ? DS.Colors.primaryText : DS.Colors.secondaryText)
                        .padding(.horizontal, DS.space12)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(isSelected ? DS.Colors.card : Color.clear)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(isSelected ? DS.Colors.border : Color.clear, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(4)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(DS.Colors.background)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(DS.Colors.border, lineWidth: 1)
        )
    }

    private func eventRow(_ event: MeshLogEvent) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.space20) {
            HStack(alignment: .top, spacing: DS.space12) {
                StatusDotView(tone: event.tone, size: 8)
                    .padding(.top, 6)

                VStack(alignment: .leading, spacing: 3) {
                    Text(event.title)
                        .font(DS.Typography.bodyRowSemibold)
                        .foregroundStyle(DS.Colors.primaryText)

                    Text(event.detail)
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                }
            }

            Spacer(minLength: DS.space12)

            Text(event.timestamp)
                .font(DS.Typography.metaMono)
                .monospacedDigit()
                .foregroundStyle(DS.Colors.secondaryText)
        }
        .padding(.vertical, DS.space16)
    }
}
