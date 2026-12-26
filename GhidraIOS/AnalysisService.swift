import Foundation
import CryptoKit
import Capstone
import ZIPFoundation

private struct CoreError: Decodable { let error: String }
struct AppError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}
private let maxBinaryBytes: UInt64 = 1024 * 1024 * 1024
private struct LoadedFile {
    let data: Data
    let report: MachOReport
    let sha256: String
    let name: String
}

@MainActor
final class AnalysisService: ObservableObject {
    @Published var report: MachOReport?
    @Published var filename = ""
    @Published var sha256 = ""
    @Published var candidates: [ArchiveCandidate] = []
    @Published var busy = false
    @Published var error: String?
    private var archiveURL: URL?
    private var scopedURL: URL?
    private var temporaryFile: URL?
    private(set) var data: Data?

    nonisolated static func localDocuments() throws -> [URL] {
        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw AppError(message: "Папка приложения недоступна.")
        }
        let files = try FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        )
        return files.filter { url in
            (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
        }.sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending }
    }

    func open(_ url: URL) {
        guard !busy else { return }
        reset()
        let hasScope = url.startAccessingSecurityScopedResource()
        if hasScope { scopedURL = url }
        busy = true
        let isArchive = ["ipa", "zip"].contains(url.pathExtension.lowercased())
        Task {
            do {
                if isArchive {
                    let items = try await Task.detached(priority: .userInitiated) {
                        try Self.listArchive(url)
                    }.value
                    archiveURL = url
                    candidates = items
                    if items.isEmpty { throw AppError(message: "В архиве не найдены подходящие файлы Mach-O.") }
                    if items.count == 1, let candidate = items.first {
                        let result = try await Task.detached(priority: .userInitiated) {
                            try Self.extractAndLoad(url, candidate: candidate)
                        }.value
                        temporaryFile = result.1
                        apply(result.0)
                    }
                } else {
                    let result = try await Task.detached(priority: .userInitiated) {
                        let copied = try Self.copyForAnalysis(url)
                        do { return (try Self.load(copied, displayName: url.lastPathComponent), copied) }
                        catch { try? FileManager.default.removeItem(at: copied); throw error }
                    }.value
                    temporaryFile = result.1
                    apply(result.0)
                }
            } catch { self.error = error.localizedDescription }
            busy = false
        }
    }

    func openCandidate(_ candidate: ArchiveCandidate) {
        guard !busy, let source = archiveURL else { return }
        busy = true
        Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    try Self.extractAndLoad(source, candidate: candidate)
                }.value
                if let old = temporaryFile { try? FileManager.default.removeItem(at: old) }
                temporaryFile = result.1
                apply(result.0)
            } catch { self.error = error.localizedDescription }
            busy = false
        }
    }

    private func apply(_ loaded: LoadedFile) {
        data = loaded.data
        report = loaded.report
        sha256 = loaded.sha256
        filename = loaded.name
        error = nil
    }
    private func reset() {
        report = nil; data = nil; filename = ""; sha256 = ""; candidates = []; archiveURL = nil; error = nil
        if let scope = scopedURL { scope.stopAccessingSecurityScopedResource() }
        scopedURL = nil
        if let temporaryFile { try? FileManager.default.removeItem(at: temporaryFile) }
        temporaryFile = nil
    }

    nonisolated private static func listArchive(_ url: URL) throws -> [ArchiveCandidate] {
        let archive = try Archive(url: url, accessMode: .read)
        let isIPA = url.pathExtension.lowercased() == "ipa"
        var result: [ArchiveCandidate] = []
        var seen = Set<String>()
        for entry in archive {
            let path = entry.path
            guard entry.type == .file, (!isIPA || path.hasPrefix("Payload/")),
                  !path.hasPrefix("__MACOSX/"), entry.uncompressedSize > 0,
                  entry.uncompressedSize <= maxBinaryBytes else { continue }
            let last = (path as NSString).lastPathComponent
            guard !last.hasPrefix("._") else { continue }
            let ext = (last as NSString).pathExtension.lowercased()
            guard ext.isEmpty || ext == "dylib" || ext == "bin" else { continue }
            guard seen.insert(path).inserted else { continue }
            result.append(ArchiveCandidate(path: path, size: entry.uncompressedSize))
            if result.count >= 4096 { break }
        }
        return result.sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending }
    }
    nonisolated private static func extractAndLoad(_ url: URL, candidate: ArchiveCandidate) throws -> (LoadedFile, URL) {
        let extracted = try Self.extract(url, candidate: candidate)
        do { return (try Self.load(extracted, displayName: candidate.path), extracted) }
        catch { try? FileManager.default.removeItem(at: extracted); throw error }
    }
    nonisolated private static func extract(_ url: URL, candidate: ArchiveCandidate) throws -> URL {
        let archive = try Archive(url: url, accessMode: .read)
        guard let entry = archive.first(where: { $0.path == candidate.path && $0.type == .file }),
              entry.uncompressedSize > 0, entry.uncompressedSize <= maxBinaryBytes else {
            throw AppError(message: "Файл внутри архива недоступен или слишком велик.")
        }
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("GhidraIOS-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: destination.path, contents: nil) else {
            throw AppError(message: "Не удалось создать временный файл.")
        }
        do {
            let output = try FileHandle(forWritingTo: destination)
            defer { try? output.close() }
            var written: UInt64 = 0
            _ = try archive.extract(entry, consumer: { chunk in
                let (next, overflow) = written.addingReportingOverflow(UInt64(chunk.count))
                guard !overflow, next <= maxBinaryBytes else { throw AppError(message: "Файл внутри архива превышает 1 ГБ.") }
                try output.write(contentsOf: chunk)
                written = next
            })
            guard written == entry.uncompressedSize else { throw AppError(message: "Размер извлечённого файла не совпадает с заявленным.") }
            return destination
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }
    nonisolated private static func copyForAnalysis(_ source: URL) throws -> URL {
        let info = try source.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard info.isRegularFile == true, let size = info.fileSize, size > 0, UInt64(size) <= maxBinaryBytes else {
            throw AppError(message: "Выбери обычный бинарный файл размером до 1 ГБ.")
        }
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("GhidraIOS-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: destination.path, contents: nil) else {
            throw AppError(message: "Не удалось создать временный файл.")
        }
        do {
            let input = try FileHandle(forReadingFrom: source)
            defer { try? input.close() }
            let output = try FileHandle(forWritingTo: destination)
            defer { try? output.close() }
            var written: UInt64 = 0
            while let chunk = try input.read(upToCount: 1024 * 1024), !chunk.isEmpty {
                let (next, overflow) = written.addingReportingOverflow(UInt64(chunk.count))
                guard !overflow, next <= maxBinaryBytes else { throw AppError(message: "Файл превышает 1 ГБ.") }
                try output.write(contentsOf: chunk)
                written = next
            }
            guard written == UInt64(size) else { throw AppError(message: "Размер файла изменился во время копирования.") }
            return destination
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }
    nonisolated private static func load(_ url: URL, displayName: String) throws -> LoadedFile {
        let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard values.isRegularFile == true, let size = values.fileSize, size > 0, UInt64(size) <= maxBinaryBytes else {
            throw AppError(message: "Выбери обычный бинарный файл размером до 1 ГБ.")
        }
        let bytes = try Data(contentsOf: url, options: .mappedIfSafe)
        guard bytes.count == size else { throw AppError(message: "Размер файла изменился во время чтения.") }
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let coreOutput: String = try bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  let result = gi_analyze(base, raw.count) else {
                throw AppError(message: "Недостаточно памяти для анализа.")
            }
            defer { gi_free(result) }
            return String(cString: result)
        }
        guard let json = coreOutput.data(using: .utf8) else { throw AppError(message: "Некорректный ответ ядра.") }
        if let e = try? JSONDecoder().decode(CoreError.self, from: json) { throw AppError(message: e.error) }
        let report = try JSONDecoder().decode(MachOReport.self, from: json)
        return LoadedFile(data: bytes, report: report, sha256: digest, name: displayName)
    }

    func instructions(for function: MachOFunction, page: Int, fileIdentity: String) throws -> [DecodedInstruction] {
        guard let data, let report, page >= 0 else { throw AppError(message: "Файл закрыт.") }
        guard !fileIdentity.isEmpty, fileIdentity == sha256 else {
            throw AppError(message: "Файл изменился. Вернись к списку и открой адрес заново.")
        }
        let (pageOffset, mulOverflow) = UInt64(page).multipliedReportingOverflow(by: 512)
        guard !mulOverflow, pageOffset < function.size else { return [] }
        let length = min(UInt64(512), function.size - pageOffset) & ~UInt64(3)
        guard length > 0 else { return [] }
        let (start, startOverflow) = function.fileOffset.addingReportingOverflow(pageOffset)
        let (end, endOverflow) = start.addingReportingOverflow(length)
        let (address, addressOverflow) = function.address.addingReportingOverflow(pageOffset)
        guard !startOverflow, !endOverflow, !addressOverflow, end <= UInt64(data.count), address % 4 == 0 else {
            throw AppError(message: "Диапазон инструкций недопустим.")
        }
        if report.cryptId != 0 {
            let (cryptStart, overflow1) = report.sliceOffset.addingReportingOverflow(report.cryptOffset)
            let (cryptEnd, overflow2) = cryptStart.addingReportingOverflow(report.cryptSize)
            guard !overflow1, !overflow2 else { throw AppError(message: "Некорректный диапазон шифрования.") }
            if start < cryptEnd && end > cryptStart { throw AppError(message: "Этот диапазон Mach-O зашифрован и не может быть дизассемблирован.") }
        }
        let engine = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        engine.skipData = true
        let chunk = data.subdata(in: Int(start)..<Int(end))
        return engine.disassemble(code: chunk, address: address).map { insn in
            DecodedInstruction(address: insn.address, fileOffset: start + (insn.address - address),
                               bytes: insn.bytes.map { String(format: "%02X", $0) }.joined(separator: " "),
                               mnemonic: insn.mnemonic, operands: insn.operandString)
        }
    }
}
