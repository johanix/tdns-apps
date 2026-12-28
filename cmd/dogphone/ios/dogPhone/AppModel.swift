//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Observation
import SwiftUI

/// The options on the chip row.
enum Chip: String, CaseIterable, Codable, Identifiable {
    case dnssec, privacy, chase, noRecursion, oots, checkingDisabled, authenticData, compact, deleg

    var id: String { rawValue }

    var flag: Flag? {
        switch self {
        case .dnssec: .dnssec
        case .noRecursion: .noRecursion
        case .oots: .oots
        case .checkingDisabled: .checkingDisabled
        case .authenticData: .authenticData
        case .compact: .compact
        case .deleg: .deleg
        case .privacy, .chase: nil
        }
    }

    var title: String {
        switch self {
        case .dnssec: "DNSSEC"
        case .privacy: "Privacy"
        case .chase: "Chase"
        case .noRecursion: "No recursion"
        case .oots: "OOTS"
        case .checkingDisabled: "CD"
        case .authenticData: "AD"
        case .compact: "Compact"
        case .deleg: "DELEG"
        }
    }

    var option: String {
        switch self {
        case .privacy: "+pr"
        case .chase: "+sigchase"
        default: flag!.rawValue
        }
    }

    var explanation: String {
        switch self {
        case .dnssec: "Return the signatures too"
        case .privacy: "Ask the resolver to use encrypted transports: strict or opportunistic"
        case .chase: "Validate the chain of trust from the root down"
        case .noRecursion: "Ask only for what the server itself knows"
        case .oots: "Ask for the server’s transport signal"
        case .checkingDisabled: "Return answers that fail validation too"
        case .authenticData: "Set the AD bit in the query"
        case .compact: "Accept compact denial of existence"
        case .deleg: "Say that DELEG is understood"
        }
    }
}

@MainActor @Observable
final class AppModel {
    enum Sheet: String, Identifiable {
        case servers, types, options, history
        var id: String { rawValue }
    }

    struct Shown {
        var question: Question
        var response: Response
        var line: String?
    }

    var question = Question() {
        didSet {
            if question != oldValue { notice = nil }
            if question.controls != oldValue.controls { settings.last = question.controls }
        }
    }
    var shown: Shown?
    var raw = false
    var sheet: Sheet?
    var notice: String?
    private(set) var running = false

    var settings: Settings { didSet { if settings != oldValue { Storage.save(settings, to: "settings.json", backedUp: true) } } }
    private(set) var memory: Memory { didSet { if memory != oldValue { Storage.save(memory, to: "memory.json", backedUp: false) } } }

    private var task: Task<Void, Never>?
    private var reading: Task<Void, Never>?
    private var typeWasSuggested = false

    /// The command that is typed. It may have a TSIG secret in it, so it is
    /// not saved.
    var line = "" { didSet { if line != oldValue { notice = nil } } }
    private var made = "" // what the controls last put in it
    private var draft = ""
    private var recalled: Int?

    init() {
        settings = Storage.load(Settings.self, from: "settings.json") ?? Settings()
        memory = Storage.load(Memory.self, from: "memory.json") ?? Memory()
        if let last = settings.last { question = last }
        if typesCommand { startCommand() }
    }

    // MARK: the controls

    var suggestions: [NameBook.Suggestion] { Array(memory.names.suggestions(for: question.name).prefix(6)) }

    /// The rest of the best suggestion, in grey after what is typed.
    var ghost: String {
        guard let first = suggestions.first, first.completes else { return "" }
        return String(first.full.dropFirst(question.name.count))
    }

    var commandLine: String {
        if typesCommand { return line }
        var q = question
        if Self.isCommand(q.name) { return q.name }
        if q.name.isEmpty && q.transport != .auto {
            q.name = "name"
            return q.command()?.line.replacing(" name.", with: " name") ?? "dog"
        }
        return q.command()?.line ?? "dog"
    }

    /// What the name field was changed to: a space takes the suggestion, and a
    /// pasted command sets the controls.
    func typed(_ text: String) {
        let pasted = text.count > question.name.count + 1
        reading?.cancel()
        if Self.isCommand(text) {
            question.name = text
            // Fast typing comes in pieces as a paste does, but does not stop.
            // A command that is typed is read when it is asked.
            if pasted {
                reading = Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    if !Task.isCancelled && readCommand() && !Self.isCommand(question.name) && question.problem == nil {
                        notice = "The server, type and options are set from the command."
                    }
                }
            }
            return
        }
        if text.hasSuffix(" ") && !Self.isCommand(text + " ") {
            question.name = String(text.dropLast())
            if let first = suggestions.first, first.completes { question.name = first.full + "." }
        } else {
            question.name = text
        }
        suggestType()
    }

    private static func isCommand(_ text: String) -> Bool {
        ["dog ", "dig "].contains(where: text.lowercased().hasPrefix)
    }

    /// Sets the controls from a command in the name field. False if it had
    /// parts that were left out.
    private func readCommand() -> Bool {
        guard let (parsed, ignored) = Question.parse(question.name, types: Set(Dog.types), servers: settings.servers)
        else { return true }
        question = parsed
        typeWasSuggested = false
        if !ignored.isEmpty { notice = "Left out: " + ignored.joined(separator: ", ") }
        return ignored.isEmpty
    }

    func take(_ name: String) {
        question.name = name
        suggestType()
    }

    private func suggestType() {
        if let type = typeSuggested(by: question.name) {
            if question.type == "A" || typeWasSuggested {
                question.type = type
                typeWasSuggested = true
            }
        } else if typeWasSuggested {
            question.type = "A"
            typeWasSuggested = false
        }
    }

    /// The types to choose from without the list of all: what the name asks for
    /// first.
    var likelyTypes: [String] {
        let usual = ["A", "AAAA", "NS", "SOA", "MX", "TXT", "HTTPS", "SVCB", "DS", "DNSKEY"]
        guard let first = typeSuggested(by: question.name) else { return usual }
        return [first] + usual.filter { $0 != first }
    }

    func choose(type: String) {
        question.type = type
        typeWasSuggested = false
    }

    func isOn(_ chip: Chip) -> Bool {
        switch chip {
        case .privacy: question.privacy != .off
        case .chase: question.chase
        default: question.flags.contains(chip.flag!)
        }
    }

    func title(_ chip: Chip) -> String {
        chip == .privacy && question.privacy != .off ? "Privacy: " + question.privacy.rawValue : chip.title
    }

    func toggle(_ chip: Chip) {
        switch chip {
        case .privacy:
            let all = Privacy.allCases
            question.privacy = all[(all.firstIndex(of: question.privacy)! + 1) % all.count]
        case .chase:
            question.chase.toggle()
        default:
            question.flags.formSymmetricDifference([chip.flag!])
        }
    }

    // MARK: the typed command

    var typesCommand: Bool { settings.typesCommand == true }

    /// Goes on in the command that the controls amount to, or in the one that
    /// was typed if the controls are as they were.
    func startCommand() {
        let command = Self.isCommand(question.name) ? question.name : TypedCommand.line(for: question)
        settings.typesCommand = true
        raw = true
        guard command != made else { return }
        made = command
        line = command
        noteKey(of: question.server)
    }

    func useControls() {
        settings.typesCommand = false
        raw = false
        notice = nil
    }

    private func noteKey(of server: Server?) {
        if let server, !server.tsigName.isEmpty { notice = "The TSIG key of \(server.title) is not in the command. Add it with -y." }
    }

    func edited(_ text: String) {
        line = text
        recalled = nil
    }

    /// The up and down arrows of a shell.
    func recall(older: Bool) {
        let lines = memory.history.map { $0.line ?? TypedCommand.line(for: $0.question) }
        let next = (recalled ?? (lines.first == line ? 0 : -1)) + (older ? 1 : -1)
        guard next < lines.count, next >= 0 || recalled != nil else { return }
        if recalled == nil { draft = line }
        recalled = next < 0 ? nil : next
        line = next < 0 ? draft : lines[next]
    }

    private func askCommand() {
        let typed = line.trimmingCharacters(in: .whitespaces)
        guard !["", "dog", "dig"].contains(typed.lowercased()) else {
            notice = "Type a command first."
            return
        }
        recalled = nil
        run(Request(line: typed), asked: controls(for: typed).question, line: typed)
    }

    /// What the controls can say of the command. The answer's cards show it,
    /// and what is asked from them goes on from it.
    private func controls(for line: String) -> (question: Question, ignored: [String]) {
        let command = Self.isCommand(line) ? line : "dog " + line
        var (question, ignored) = Question.parse(command, types: Set(Dog.types), servers: settings.servers) ?? (Question(), [])
        question.name = Self.complete(question.name)
        return (question, ignored)
    }

    /// The answer's cards ask with the controls: they are set from the command
    /// that was answered. Returns what they cannot say of it.
    private func leaveCommand() -> String? {
        guard typesCommand else { return nil }
        useControls()
        guard let answered = shown?.line else { return nil }
        let (parsed, ignored) = controls(for: answered)
        question = parsed
        typeWasSuggested = false
        return ignored.isEmpty ? nil : "Left out: " + ignored.joined(separator: ", ")
    }

    // MARK: asking

    func ask() {
        if typesCommand { return askCommand() }
        reading?.cancel()
        if !readCommand() { return }
        question.name = Self.complete(question.name.trimmingCharacters(in: .whitespaces))
        if let problem = question.problem, problem.blocks { return }
        let asked = question
        let secret = asked.server.flatMap { $0.tsigName.isEmpty ? nil : Keychain.secret(for: $0.id) }
        if let server = asked.server, !server.tsigName.isEmpty, secret == nil {
            notice = "The TSIG secret of \(server.title) is not on this device. Edit the server to enter it."
            return
        }
        guard let (request, _) = asked.command(tsigSecret: secret) else {
            notice = asked.name.isEmpty ? "Type a name or an address first." : "That is not a domain name or an address."
            return
        }
        run(request, asked: asked)
    }

    private static func complete(_ name: String) -> String {
        name.isEmpty || name.hasSuffix(".") || DomainName.isAddress(name) ? name : name + "."
    }

    private func run(_ request: Request, asked: Question, line: String? = nil) {
        notice = nil
        task?.cancel()
        running = true
        task = Task {
            let response = await Dog.run(request)
            // Another question has taken over, or Stop was pressed.
            if Task.isCancelled { return }
            shown = Shown(question: asked, response: response, line: line)
            running = false
            remember(asked, response, line: line)
        }
    }

    func stop() {
        task?.cancel()
        running = false
    }

    func ask(about name: String, type: String = "A") {
        let left = leaveCommand()
        question.name = name
        question.type = type
        typeWasSuggested = false
        ask()
        if let left { notice = left }
    }

    func load(_ asked: Memory.Asked) {
        if let typed = asked.line {
            if !typesCommand { startCommand() }
            edited(typed)
            return
        }
        if typesCommand { useControls() }
        question = asked.question
        typeWasSuggested = false
    }

    func use(_ endpoint: Response.Endpoint) {
        guard let transport = Transport(rawValue: endpoint.transport) else { return }
        let standard = ["udp": 53, "tcp": 53, "dot": 853, "doq": 853, "doh": 443][endpoint.transport]
        var server = Server(name: endpoint.name ?? endpoint.address, address: endpoint.address)
        if endpoint.port != standard { server.port = String(endpoint.port) }
        if let path = endpoint.path, path != "/dns-query" { server.path = path }
        // What discovery verified stays verified.
        if let pin = endpoint.pin { server.pins = [pin] }
        let left = leaveCommand()
        if question.server?.address != server.address || !server.pins.isEmpty || !server.port.isEmpty || !server.path.isEmpty {
            question.server = server
        }
        question.transport = transport
        question.direct = true
        if !question.name.isEmpty { ask() }
        if let left { notice = left }
    }

    /// Asks again at the port, which the server did not say it has.
    func askDirectly() {
        let left = leaveCommand()
        question.direct = true
        ask()
        if let left { notice = left }
    }

    private func remember(_ asked: Question, _ response: Response, line: String?) {
        guard !settings.privateMode else { return }
        if let line {
            guard response.error == nil, !TypedCommand.hasKey(line) else { return }
            memory.remember(asked, line: line)
            // The command may have had several names.
            guard asked.name.lowercased() == (response.answer?.name ?? response.chain?.name)?.lowercased() else { return }
        } else {
            guard response.answer != nil || response.chain != nil || response.discovery != nil else { return }
            memory.remember(asked)
        }
        if let a = response.answer, ["NOERROR", "NXDOMAIN"].contains(a.rcode) {
            memory.names.learn(asked.name, zone: a.zone, exists: a.rcode == "NOERROR")
        } else if let c = response.chain {
            let missing = c.steps.contains { $0.answer && $0.lines == ["There is no such name."] }
            memory.names.learn(asked.name, zone: c.zone, exists: !missing)
        }
    }

    func forget(zone: String) { memory.names.forget(zone: zone) }
    func forget(_ asked: Memory.Asked) { memory.history.removeAll { $0.id == asked.id } }
    func forgetEverything() { memory = Memory() }

    // MARK: servers

    func choose(_ server: Server?) {
        if typesCommand {
            edited(TypedCommand.line(line, asking: server))
            noteKey(of: server)
        } else {
            question.server = server
            question.direct = nil
        }
    }

    func isChosen(_ server: Server?) -> Bool {
        typesCommand ? TypedCommand.server(in: line) == server.map { TypedCommand.words(for: $0)[0] } : question.server?.id == server?.id
    }

    var serverTitle: String {
        guard typesCommand else { return question.server?.title ?? "System resolver" }
        return settings.servers.first(where: isChosen)?.title ?? TypedCommand.server(in: line).map { String($0.trimmingPrefix("@")) } ?? "System resolver"
    }

    var serverPlace: String { typesCommand ? "from the command" : question.server?.place ?? "from this network" }

    func save(_ server: Server) {
        if let i = settings.servers.firstIndex(where: { $0.id == server.id }) {
            settings.servers[i] = server
        } else {
            settings.servers.append(server)
        }
        choose(server)
    }

    func remove(_ server: Server) {
        settings.servers.removeAll { $0.id == server.id }
        if !Keychain.setSecret("", for: server.id) { notice = "The TSIG secret of \(server.title) could not be removed." }
        if question.server?.id == server.id { question.server = nil }
    }
}
