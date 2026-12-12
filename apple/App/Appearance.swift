import SwiftUI

enum Brand {
    static let blue = Color(red: 54/255, green: 92/255, blue: 245/255)
    static let green = Color(red: 7/255, green: 150/255, blue: 109/255)
    static let mist = Color(red: 245/255, green: 247/255, blue: 251/255)
    static let ink = Color(red: 19/255, green: 35/255, blue: 62/255)
}

struct BrandMark: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 10).fill(Brand.blue)
            Path { path in
                path.move(to: CGPoint(x: 26, y: 9))
                path.addLine(to: CGPoint(x: 14, y: 9))
                path.addArc(center: CGPoint(x: 14, y: 14), radius: 5,
                            startAngle: .degrees(-90), endAngle: .degrees(-270), clockwise: true)
                path.addLine(to: CGPoint(x: 16, y: 19))
                path.move(to: CGPoint(x: 10, y: 27))
                path.addLine(to: CGPoint(x: 22, y: 27))
                path.addArc(center: CGPoint(x: 22, y: 22), radius: 5,
                            startAngle: .degrees(90), endAngle: .degrees(-90), clockwise: true)
                path.addLine(to: CGPoint(x: 20, y: 17))
            }
            .stroke(.white, style: StrokeStyle(lineWidth: 3.6, lineCap: .round, lineJoin: .round))
            Circle().fill(.white).frame(width: 5.4, height: 5.4).position(x: 26, y: 9)
            Circle().fill(.white).frame(width: 5.4, height: 5.4).position(x: 10, y: 27)
        }
        .frame(width: 36, height: 36)
        .accessibilityHidden(true)
    }
}

private struct Panel: ViewModifier {
    @Environment(\.colorScheme) private var scheme

    func body(content: Content) -> some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(scheme == .dark ? Color.white.opacity(0.07) : .white, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.secondary.opacity(0.1)))
    }
}

extension View {
    func panel() -> some View { modifier(Panel()) }
}

extension Profile {
    var modeTitle: String { mode == .managed ? "管理模式" : "独立模式" }
}

struct ChoiceRow: View {
    let title: String
    let detail: String?
    let selected: Bool
    let enabled: Bool
    let action: () -> Void

    var body: some View {
        if enabled {
            Button(action: action) { row }.buttonStyle(.plain)
        } else { row }
    }

    private var row: some View {
        HStack(spacing: 12) {
            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(selected ? Brand.blue : Color.secondary)
                .accessibilityHidden(true)
            Text(title).multilineTextAlignment(.leading)
            Spacer()
            if let detail { Text(detail).font(.subheadline).monospacedDigit().foregroundStyle(.secondary) }
        }
        .padding(10)
        .frame(minHeight: 44)
        .background(selected ? Brand.blue.opacity(0.08) : Color.clear, in: RoundedRectangle(cornerRadius: 10))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityValue(selected ? "已选择" : "")
    }
}
