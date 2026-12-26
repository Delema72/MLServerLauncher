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
        defer { try? FileManager.default.removeItem(at: sample) }
        do {
            try FileManager.default.createDirectory(at: documents, withIntermediateDirectories: true)
            guard let executable = Bundle.main.executableURL else { throw AppError(message: "Нет исполняемого файла теста.") }
            do {
                let archive = try Archive(url: sample, accessMode: .create)
                try archive.addEntry(with: "Payload/Test.app/Test", fileURL: executable, compressionMethod: .deflate)
            }
            analysis.open(sample)
            try await waitForAnalysis()
            guard analysis.candidates.count == 1, let candidate = analysis.candidates.first else {
                throw AppError(message: "Файл в тестовом IPA не найден.")
            }
            analysis.openCandidate(candidate)
            try await waitForAnalysis()
            guard let report = analysis.report, report.arch == "arm64", let first = report.functions.first else {
                throw AppError(message: analysis.error ?? "Не удалось разобрать тестовый Mach-O.")
            }
            let instructions = try analysis.instructions(for: first, page: 0, fileIdentity: analysis.sha256)
            guard !instructions.isEmpty else { throw AppError(message: "Capstone не вернул инструкции.") }
            let result: [String: Any] = ["ok": true, "arch": report.arch, "functions": report.functions.count,
                                         "instructions": instructions.count, "candidates": analysis.candidates.count,
                                         "sha256": analysis.sha256]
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
