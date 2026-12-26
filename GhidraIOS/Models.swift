import Foundation

struct MachOReport: Decodable {
    let arch: String
    let uuid: String
    let sliceOffset: UInt64
    let sliceSize: UInt64
    let imageBase: UInt64
    let hasImageBase: Bool
    let fileType: UInt32
    let flags: UInt32
    let cryptOffset: UInt64
    let cryptSize: UInt64
    let cryptId: UInt32
    let sections: [MachOSection]
    let symbols: [MachOSymbol]
    let functions: [MachOFunction]
    let strings: [MachOString]
    let warnings: [String]

    func relative(_ address: UInt64) -> String {
        guard hasImageBase, address >= imageBase else { return "—" }
        return hex(address - imageBase)
    }
}
struct MachOSection: Decodable, Identifiable {
    let segment: String
    let name: String
    let address: UInt64
    let size: UInt64
    let fileOffset: UInt64
    let executable: Bool
    let fileBacked: Bool
    var id: String { "\(segment):\(name):\(address):\(fileOffset)" }
}
struct MachOSymbol: Decodable, Identifiable {
    let name: String
    let address: UInt64
    let defined: Bool
    var id: String { "\(name):\(address):\(defined)" }
}
struct MachOFunction: Decodable, Identifiable {
    let name: String
    let source: String
    let section: String
    let address: UInt64
    let size: UInt64
    let fileOffset: UInt64
    var id: UInt64 { address }
}
struct MachOString: Decodable, Identifiable {
    let text: String
    let address: UInt64
    let fileOffset: UInt64
    var id: UInt64 { fileOffset }
}
struct ArchiveCandidate: Identifiable {
    let path: String
    let size: UInt64
    var id: String { path }
}
struct DecodedInstruction: Identifiable {
    let address: UInt64
    let fileOffset: UInt64
    let bytes: String
    let mnemonic: String
    let operands: String
    var id: UInt64 { address }
}
func hex(_ n: UInt64) -> String { "0x" + String(n, radix: 16, uppercase: true) }
