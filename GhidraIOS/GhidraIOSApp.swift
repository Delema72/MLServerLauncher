import SwiftUI
#if DEBUG
import ZIPFoundation
#endif

@main
struct GhidraIOSApp: App {
    @StateObject private var analysis = AnalysisService()
    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(analysis)
#if DEBUG
                .task { await runSmokeTestIfRequested() }
#endif
        }
    }

#if DEBUG
    @MainActor
    private func runSmokeTestIfRequested() async {
        guard CommandLine.arguments.contains("--smoke-test") else { return }
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let output = documents.appendingPathComponent("ghidra-smoke.json")
        let sample = FileManager.default.temporaryDirectory.appendingPathComponent("ghidra-smoke-\(UUID().uuidString).ipa")
        let rootZip = FileManager.default.temporaryDirectory.appendingPathComponent("ghidra-root-\(UUID().uuidString).zip")
        let localZip = documents.appendingPathComponent("ghidra-local-\(UUID().uuidString).zip")
        let sidecar = FileManager.default.temporaryDirectory.appendingPathComponent("ghidra-sidecar-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: sample)
            try? FileManager.default.removeItem(at: rootZip)
            try? FileManager.default.removeItem(at: localZip)
            try? FileManager.default.removeItem(at: sidecar)
        }
        do {
            try FileManager.default.createDirectory(at: documents, withIntermediateDirectories: true)
            guard let executable = Bundle.main.executableURL else { throw AppError(message: "Нет исполняемого файла теста.") }
            do {
                let archive = try Archive(url: sample, accessMode: .create)
                try archive.addEntry(with: "Payload/Test.app/Test", fileURL: executable, compressionMethod: .deflate)
            }
            analysis.open(sample)
            try await waitForAnalysis()
            guard analysis.candidates.count == 1, let ipaReport = analysis.report,
                  ipaReport.arch == "arm64", !ipaReport.functions.isEmpty else {
                throw AppError(message: analysis.error ?? "Тестовый IPA не открыт автоматически.")
            }
            let ipaSHA = analysis.sha256
            try Data([0, 1, 2, 3]).write(to: sidecar)
            do {
                let archive = try Archive(url: rootZip, accessMode: .create)
                try archive.addEntry(with: "UnityFramework", fileURL: executable, compressionMethod: .deflate)
                try archive.addEntry(with: "__MACOSX/._UnityFramework", fileURL: sidecar)
            }
            analysis.open(rootZip)
            try await waitForAnalysis()
            guard analysis.candidates.count == 1, analysis.candidates.first?.path == "UnityFramework",
                  let report = analysis.report, report.arch == "arm64", let first = report.functions.first,
                  analysis.sha256 == ipaSHA else {
                throw AppError(message: analysis.error ?? "ZIP с бинарником в корне не открыт автоматически.")
            }
            let instructions = try analysis.instructions(for: first, page: 0, fileIdentity: analysis.sha256)
            guard !instructions.isEmpty else { throw AppError(message: "Capstone не вернул инструкции.") }
            guard Bundle.main.object(forInfoDictionaryKey: "UIFileSharingEnabled") as? Bool == true,
                  Bundle.main.object(forInfoDictionaryKey: "LSSupportsOpeningDocumentsInPlace") as? Bool == true else {
                throw AppError(message: "Доступ к папке приложения не включён в Info.plist.")
            }
            try FileManager.default.copyItem(at: rootZip, to: localZip)
            guard try AnalysisService.localDocuments().contains(where: { $0.standardizedFileURL == localZip.standardizedFileURL }) else {
                throw AppError(message: "Тестовый ZIP не найден в папке приложения.")
            }
            analysis.open(localZip)
            try await waitForAnalysis()
            guard analysis.report?.arch == "arm64", analysis.sha256 == ipaSHA else {
                throw AppError(message: analysis.error ?? "Файл из папки приложения не открылся.")
            }
            let result: [String: Any] = ["ok": true, "arch": report.arch, "functions": report.functions.count,
                                         "instructions": instructions.count, "candidates": analysis.candidates.count,
                                         "ipa_auto_open": true, "zip_root_auto_open": true,
                                         "local_documents_import": true, "file_sharing_enabled": true, "sha256": analysis.sha256]
            try JSONSerialization.data(withJSONObject: result).write(to: output, options: .atomic)
        } catch {
            let result: [String: Any] = ["ok": false, "error": error.localizedDescription]
            if let data = try? JSONSerialization.data(withJSONObject: result) { try? data.write(to: output, options: .atomic) }
        }
    }

    @MainActor
    private func waitForAnalysis() async throws {
        for _ in 0..<400 {
            if !analysis.busy {
                if let error = analysis.error { throw AppError(message: error) }
                return
            }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        throw AppError(message: "Время ожидания анализа истекло.")
    }
#endif
}
