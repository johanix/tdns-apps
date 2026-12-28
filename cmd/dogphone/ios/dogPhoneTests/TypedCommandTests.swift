//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import XCTest
@testable import dogPhone

final class TypedCommandTests: XCTestCase {
    func testLineFromTheControls() {
        var q = Question(name: "example.net", type: "MX", server: Server(address: "192.0.2.53", tsigName: "key."))
        XCTAssertEqual(TypedCommand.line(for: q), "dog @192.0.2.53 example.net. MX")
        q.name = ""
        XCTAssertEqual(TypedCommand.line(for: q), "dog @192.0.2.53 MX ")
        XCTAssertEqual(TypedCommand.line(for: Question()), "dog ")
    }

    /// A secret must not get into the history, however dog lets -y be written.
    func testHasKey() {
        for line in ["dog a.example -y k:c2VjcmV0", "dog -yk:c2VjcmV0 a.example", "dog -dy k:c2VjcmV0 a.example",
                     "dog --tsig=k:c2VjcmV0 a.example", "dog --tsig k:c2VjcmV0", "-y k:c2VjcmV0 -y= a.example"] {
            XCTAssertTrue(TypedCommand.hasKey(line), line)
        }
        XCTAssertFalse(TypedCommand.hasKey("dog @192.0.2.1 my-y.example -p 53 +do -x 192.0.2.2"))
    }

    func testAnotherServer() {
        let plain = Server(address: "192.0.2.1", port: "5353")
        let doh = Server(address: "2001:db8::1", path: "/me", pins: ["abc"])
        XCTAssertEqual(TypedCommand.line("dog @9.9.9.9 -p 53 example.net AXFR +tlsa", asking: plain), "dog @192.0.2.1 -p 5353 example.net AXFR")
        XCTAssertEqual(TypedCommand.line("example.net +do", asking: doh), "dog @https://[2001:db8::1]/me +pin=abc example.net +do")
        XCTAssertEqual(TypedCommand.line("dog @9.9.9.9 example.net", asking: nil), "dog example.net")
        XCTAssertEqual(TypedCommand.line("dog ", asking: plain), "dog @192.0.2.1 -p 5353 ")
    }

    /// The servers and the history of the version before are still read.
    func testReadsWhatWasSavedBefore() throws {
        let settings = try JSONEncoder().encode(Settings()), memory = Data(#"{"history":[],"names":"#.utf8)
            + (try JSONEncoder().encode(NameBook())) + Data("}".utf8)
        XCTAssertFalse(String(decoding: settings, as: UTF8.self).contains("typesCommand"))
        XCTAssertNil(try JSONDecoder().decode(Settings.self, from: settings).typesCommand)
        XCTAssertNoThrow(try JSONDecoder().decode(Memory.self, from: memory))
    }

    func testHistoryKeepsTypedCommandsApart() {
        var memory = Memory()
        let q = Question(name: "example.net.")
        memory.remember(q)
        memory.remember(q, line: "dog example.net")
        memory.remember(q, line: "dog example.net AXFR")
        memory.remember(q, line: "dog example.net")
        XCTAssertEqual(memory.history.map(\.line), ["dog example.net", "dog example.net AXFR", nil])
    }
}
