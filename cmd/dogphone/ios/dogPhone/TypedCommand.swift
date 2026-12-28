//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import SwiftUI
import UIKit

/// What the app does to a typed command. Dog reads it, not the app.
enum TypedCommand {
    /// The command that the controls amount to, to go on from: without the
    /// TSIG key, and without a name if there is none.
    static func line(for question: Question) -> String {
        var q = question
        q.server?.tsigName = ""
        if q.name.isEmpty && q.transport != .auto { q.name = "name" }
        guard let line = q.command()?.line else { return "dog " }
        return question.name.isEmpty ? line.replacing(" name.", with: "") + " " : line
    }

    /// Whether the command has, or may have, a TSIG secret in it.
    static func hasKey(_ line: String) -> Bool {
        line.split(whereSeparator: \.isWhitespace).contains {
            $0.hasPrefix("--tsig") || $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("y")
        }
    }

    static func server(in line: String) -> String? {
        line.split(whereSeparator: \.isWhitespace).first(where: isServer).map(String.init)
    }

    private static func isServer(_ word: Substring) -> Bool { word.hasPrefix("@") || word.contains("://") }

    /// The words that say which server to ask, and how to check it.
    static func words(for server: Server) -> [String] {
        var words: [String]
        if server.path.isEmpty {
            words = ["@" + server.address] + (server.port.isEmpty ? [] : ["-p", server.port])
        } else {
            let host = server.address.contains(":") ? "[\(server.address)]" : server.address
            words = ["@https://" + host + (server.port.isEmpty ? "" : ":" + server.port)
                + (server.path.hasPrefix("/") ? "" : "/") + server.path]
        }
        return words + server.pins.map { "+pin=" + $0 } + (server.tlsa ? ["+tlsa"] : [])
    }

    /// The command with another server in it; nil is the system's resolver.
    static func line(_ line: String, asking server: Server?) -> String {
        var rest = line.split(whereSeparator: \.isWhitespace)[...], kept: [String] = []
        if let first = rest.first, ["dog", "dig"].contains(first.lowercased()) { rest = rest.dropFirst() }
        while let word = rest.popFirst() {
            let lower = word.lowercased()
            if word == "-p" || word == "--port" {
                rest = rest.dropFirst()
            } else if !isServer(word), !word.hasPrefix("-p"), !word.hasPrefix("--port="), !lower.hasPrefix("+pin="), lower != "+tlsa" {
                kept.append(String(word))
            }
        }
        return (["dog"] + (server.map(words) ?? []) + kept).joined(separator: " ") + (kept.isEmpty ? " " : "")
    }
}

/// The field for a typed command, and the keys that are far away on the
/// keyboard of a phone.
struct CommandEntry: View {
    @Environment(AppModel.self) private var model
    @State private var field = CommandField.Handle()

    var body: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                ChipButton(title: "↑", on: false, mono: true) { model.recall(older: true) }.accessibilityLabel("Earlier command")
                ChipButton(title: "↓", on: false, mono: true) { model.recall(older: false) }.accessibilityLabel("Later command")
                ForEach(["@", "+", "-", "=", ":", "/", "."], id: \.self) { key in
                    ChipButton(title: key, on: false, mono: true) { field.view?.insertText(key) }
                }
            }
            .padding(.horizontal, 12)
        }
        .scrollIndicators(.hidden)

        HStack(alignment: .bottom, spacing: 8) {
            CommandField(text: model.line, handle: field, edited: model.edited, go: model.ask, recall: model.recall)
                .padding(.horizontal, 10)
                .overlay { RoundedRectangle(cornerRadius: 11).stroke(.tint, lineWidth: 1.5) }
            AskButton {
                field.view?.resignFirstResponder()
                model.ask()
            }
        }
        .padding(.horizontal, 12)
    }
}

/// A UITextView, since a TextField does not say where the cursor is, and makes
/// a long dash of "--".
struct CommandField: UIViewRepresentable {
    final class Handle { weak var view: UITextView? }

    var text: String
    var handle: Handle
    var edited: (String) -> Void
    var go: () -> Void
    var recall: (Bool) -> Void

    final class Field: UITextView {
        var recall: (Bool) -> Void = { _ in }

        override var keyCommands: [UIKeyCommand]? {
            [UIKeyCommand.inputUpArrow, UIKeyCommand.inputDownArrow].map {
                let key = UIKeyCommand(input: $0, modifierFlags: [], action: #selector(arrow))
                key.wantsPriorityOverSystemBehavior = true
                return key
            }
        }

        @objc private func arrow(_ key: UIKeyCommand) { recall(key.input == UIKeyCommand.inputUpArrow) }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil { becomeFirstResponder() }
        }
    }

    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: CommandField
        init(_ parent: CommandField) { self.parent = parent }

        func textViewDidChange(_ view: UITextView) { parent.edited(view.text) }

        /// Return asks. Pasted lines become one.
        func textView(_ view: UITextView, shouldChangeTextIn range: NSRange, replacementText text: String) -> Bool {
            if text == "\n" {
                // The answer needs the room on a phone. On an iPad the next
                // command can be typed at once.
                if UIDevice.current.userInterfaceIdiom == .phone { view.resignFirstResponder() }
                parent.go()
                return false
            }
            guard text.contains(where: \.isNewline) else { return true }
            view.insertText(text.split(whereSeparator: \.isNewline).joined(separator: " "))
            return false
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> Field {
        let view = Field()
        view.delegate = context.coordinator
        // A line ends anywhere, as in a terminal, and not inside an option only
        // because it has a "-".
        let lines = NSMutableParagraphStyle()
        lines.lineBreakMode = .byCharWrapping
        view.font = .monospacedSystemFont(ofSize: 16, weight: .medium)
        view.typingAttributes[.paragraphStyle] = lines
        view.backgroundColor = .clear
        view.textContainer.lineFragmentPadding = 0
        view.textContainerInset = UIEdgeInsets(top: 14, left: 0, bottom: 14, right: 0)
        view.autocapitalizationType = .none
        view.autocorrectionType = .no
        view.spellCheckingType = .no
        view.smartDashesType = .no
        view.smartQuotesType = .no
        view.smartInsertDeleteType = .no
        view.keyboardType = .webSearch
        view.returnKeyType = .go
        view.accessibilityLabel = "dog command"
        handle.view = view
        return view
    }

    func updateUIView(_ view: Field, context: Context) {
        context.coordinator.parent = self
        view.recall = recall
        if view.text != text { view.text = text } // and the cursor goes to the end
    }

    /// As high as the text, up to four lines.
    func sizeThatFits(_ proposal: ProposedViewSize, uiView: Field, context: Context) -> CGSize? {
        guard let width = proposal.width, width.isFinite else { return nil }
        let height = uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude)).height
        return CGSize(width: width, height: min(max(height, 48), 28 + 4 * uiView.font!.lineHeight))
    }
}
