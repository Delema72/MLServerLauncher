import SwiftUI
import UniformTypeIdentifiers
import UIKit

struct RootView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var importing = false
    var body: some View {
        TabView {
            OverviewView(importing: $importing).tabItem { Label("Файл", systemImage: "doc") }
            FunctionsView().tabItem { Label("Код", systemImage: "chevron.left.forwardslash.chevron.right") }
            StringsView().tabItem { Label("Строки", systemImage: "textformat") }
            SymbolsView().tabItem { Label("Символы", systemImage: "list.bullet.rectangle") }
            HexView().tabItem { Label("Hex", systemImage: "number") }
        }
        .tint(.purple)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .item], allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls): if let url = urls.first { analysis.open(url) }
            case .failure(let error): analysis.error = error.localizedDescription
            }
        }
        .overlay {
            if analysis.busy {
                ZStack {
                    Color.black.opacity(0.35).ignoresSafeArea()
                    ProgressView("Анализ файла…").padding(24).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
                }
            }
        }
        .alert("Ошибка", isPresented: Binding(get: { analysis.error != nil }, set: { if !$0 { analysis.error = nil } })) {
            Button("ОК", role: .cancel) { analysis.error = nil }
        } message: { Text(analysis.error ?? "") }
    }
}

private struct OverviewView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @Environment(\.scenePhase) private var scenePhase
    @Binding var importing: Bool
    @State private var documentFiles: [URL] = []
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button { importing = true } label: { Label("Открыть IPA, ZIP или Mach-O", systemImage: "folder") }
                        .disabled(analysis.busy)
                    Text("Файлы анализируются локально на устройстве.")
                        .font(.footnote).foregroundStyle(.secondary)
                    Text("Версия \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Файлы в папке приложения") {
                    Text("В приложении «Файлы» скопируй файл в «На iPhone» → «Ghidra iOS», затем вернись сюда.")
                        .font(.footnote).foregroundStyle(.secondary)
                    if documentFiles.isEmpty {
                        Text("Папка пуста.").font(.footnote).foregroundStyle(.secondary)
                    } else {
                        ForEach(documentFiles, id: \.self) { url in
                            Button { analysis.open(url) } label: {
                                Label(url.lastPathComponent, systemImage: "doc")
                            }.disabled(analysis.busy)
                        }
                    }
                    Button { refreshDocuments() } label: { Label("Обновить папку", systemImage: "arrow.clockwise") }
                }
                if !analysis.candidates.isEmpty {
                    Section("Файлы внутри архива") {
                        Text("Выбери исполняемый файл или библиотеку.").font(.footnote).foregroundStyle(.secondary)
                        ForEach(analysis.candidates) { entry in
                            Button { analysis.openCandidate(entry) } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(entry.path).font(.system(.caption, design: .monospaced)).lineLimit(3)
                                    Text(ByteCountFormatter.string(fromByteCount: Int64(entry.size), countStyle: .file))
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                            }.disabled(analysis.busy)
                        }
                    }
                }
                if let report = analysis.report {
                    Section("Сборка") {
                        InfoRow(title: "Файл", value: analysis.filename)
                        InfoRow(title: "Архитектура", value: report.arch)
                        InfoRow(title: "UUID", value: report.uuid)
                        InfoRow(title: "SHA-256 файла", value: analysis.sha256)
                        InfoRow(title: "Тип Mach-O", value: hex(UInt64(report.fileType)))
                        InfoRow(title: "Image base (__TEXT)", value: report.hasImageBase ? hex(report.imageBase) : "не найден")
                        InfoRow(title: "Slice file offset", value: hex(report.sliceOffset))
                        InfoRow(title: "Slice size", value: hex(report.sliceSize))
                        InfoRow(title: "Шифрование", value: report.cryptId == 0 ? "не отмечено" : "cryptid = \(report.cryptId)")
                    }
                    if !report.warnings.isEmpty {
                        Section("Примечания") { ForEach(Array(report.warnings.enumerated()), id: \.offset) { _, warning in Text(warning).font(.footnote) } }
                    }
                    Section("Секции — \(report.sections.count)") {
                        ForEach(Array(report.sections.enumerated()), id: \.offset) { _, section in
                            VStack(alignment: .leading, spacing: 4) {
                                Text("\(section.segment),\(section.name)").font(.system(.subheadline, design: .monospaced))
                                Text("VA \(hex(section.address))  •  размер \(hex(section.size))")
                                    .font(.caption).foregroundStyle(.secondary)
                                if section.fileBacked { Text("file offset \(hex(section.fileOffset))").font(.caption).foregroundStyle(.secondary) }
                            }.textSelection(.enabled)
                        }
                    }
                }
            }
            .navigationTitle("Ghidra iOS")
            .onAppear { refreshDocuments() }
            .onChange(of: scenePhase) { phase in
                if phase == .active { refreshDocuments() }
            }
        }
    }

    private func refreshDocuments() {
        do { documentFiles = try AnalysisService.localDocuments() }
        catch { analysis.error = "Не удалось прочитать папку приложения: \(error.localizedDescription)" }
    }
}
private struct InfoRow: View {
    let title: String
    let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
        }.padding(.vertical, 2)
    }
}
private struct EmptyHint: View {
    let text: String
    var body: some View { Text(text).foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity).padding() }
}

private struct FunctionsView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var query = ""
    private var filtered: [MachOFunction] {
        guard let report = analysis.report else { return [] }
        let match = report.functions.lazy.filter {
            query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || hex($0.address).localizedCaseInsensitiveContains(query) || report.relative($0.address).localizedCaseInsensitiveContains(query)
        }
        return Array(match.prefix(2000))
    }
    var body: some View {
        NavigationStack {
            Group {
                if let report = analysis.report {
                    List {
                        NavigationLink("Перейти к адресу") { AddressJumpView() }
                        ForEach(filtered) { item in
                            NavigationLink { FunctionView(function: item, fileIdentity: analysis.sha256) } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(item.name).font(.system(.subheadline, design: .monospaced)).lineLimit(2)
                                    Text("VA \(hex(item.address))  •  RVA \(report.relative(item.address))")
                                        .font(.caption).foregroundStyle(.secondary)
                                    Text("file offset \(hex(item.fileOffset))  •  \(item.source)")
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .searchable(text: $query, prompt: "Имя, VA или RVA")
                } else { EmptyHint(text: "Открой Mach-O или выбери файл внутри IPA.") }
            }.navigationTitle("Функции")
        }
    }
}
private struct AddressJumpView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var input = ""
    @State private var kind = 0
    @State private var selected: MachOFunction?
    var body: some View {
        Form {
            Picker("Тип", selection: $kind) {
                Text("VA").tag(0); Text("RVA").tag(1); Text("File offset").tag(2)
            }.pickerStyle(.segmented)
            TextField("Шестнадцатеричное значение, например 0x1234", text: $input)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .font(.system(.body, design: .monospaced))
            Button("Открыть инструкции") { openAddress() }
            Text("VA — статический адрес Mach-O. RVA считается от __TEXT. File offset указан от начала выбранного файла, включая FAT-заголовок.")
                .font(.footnote).foregroundStyle(.secondary)
        }
        .navigationTitle("Переход")
        .sheet(item: $selected) { function in
            NavigationStack {
                FunctionView(function: function, fileIdentity: analysis.sha256)
                    .toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button("Готово") { selected = nil } } }
            }
        }
    }
    private func openAddress() {
        guard let report = analysis.report else { return }
        let raw = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let digits = raw.hasPrefix("0x") ? String(raw.dropFirst(2)) : raw
        guard let value = UInt64(digits, radix: 16) else { analysis.error = "Введи шестнадцатеричный адрес."; return }
        var va = value
        if kind == 1 {
            guard report.hasImageBase else { analysis.error = "В файле не найден __TEXT."; return }
            let (result, overflow) = report.imageBase.addingReportingOverflow(value)
            guard !overflow else { analysis.error = "RVA выходит за диапазон адресов."; return }
            va = result
        }
        let section: MachOSection?
        if kind == 2 {
            section = report.sections.first { $0.executable && $0.fileBacked && value >= $0.fileOffset && value - $0.fileOffset < $0.size }
            guard let found = section else { analysis.error = "File offset не попадает в секцию кода."; return }
            va = found.address + (value - found.fileOffset)
        } else {
            section = report.sections.first { $0.executable && $0.fileBacked && va >= $0.address && va - $0.address < $0.size }
        }
        guard let section, va % 4 == 0 else { analysis.error = "Адрес не попадает в секцию ARM64-кода или не выровнен на 4 байта."; return }
        let delta = va - section.address
        selected = MachOFunction(name: "address_\(hex(va))", source: "manual address", section: "\(section.segment),\(section.name)",
                                 address: va, size: section.size - delta, fileOffset: section.fileOffset + delta)
    }
}
private struct FunctionView: View {
    @EnvironmentObject private var analysis: AnalysisService
    let function: MachOFunction
    let fileIdentity: String
    @State private var page = 0
    @State private var instructions: [DecodedInstruction] = []
    @State private var problem: String?
    private var lastPage: Int { function.size == 0 ? 0 : Int((function.size - 1) / 512) }
    var body: some View {
        List {
            Section {
                InfoRow(title: "Имя", value: function.name)
                InfoRow(title: "VA (статический)", value: hex(function.address))
                InfoRow(title: "RVA от __TEXT", value: analysis.report?.relative(function.address) ?? "—")
                InfoRow(title: "File offset", value: hex(function.fileOffset))
                InfoRow(title: "Диапазон", value: "\(hex(function.size)) байт • \(function.source)")
                HStack {
                    Button("Назад") { page -= 1 }.disabled(page == 0)
                    Spacer()
                    Text("\(page + 1) / \(lastPage + 1)").font(.caption)
                    Spacer()
                    Button("Дальше") { page += 1 }.disabled(page >= lastPage)
                }
            }
            Section("ARM64 • Capstone") {
                if let problem { Text(problem).foregroundStyle(.orange) }
                else if instructions.isEmpty { Text("Нет декодированных инструкций.").foregroundStyle(.secondary) }
                else {
                    ForEach(instructions) { insn in
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(hex(insn.address))  •  file \(hex(insn.fileOffset))")
                                .font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                            HStack(alignment: .top, spacing: 8) {
                                Text(insn.bytes).foregroundStyle(.secondary)
                                Text(insn.mnemonic).foregroundStyle(.purple).bold()
                                Text(insn.operands)
                            }.font(.system(.caption, design: .monospaced))
                        }
                        .textSelection(.enabled)
                        .contextMenu { Button("Копировать") { UIPasteboard.general.string = "\(hex(insn.address))  \(insn.mnemonic) \(insn.operands)" } }
                    }
                }
            }
        }
        .navigationTitle("Инструкции").navigationBarTitleDisplayMode(.inline)
        .task(id: "\(analysis.sha256):\(page)") {
            do { instructions = try analysis.instructions(for: function, page: page, fileIdentity: fileIdentity); problem = nil }
            catch { instructions = []; problem = error.localizedDescription }
        }
    }
}
private struct StringsView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var query = ""
    var body: some View {
        NavigationStack {
            Group {
                if let report = analysis.report {
                    let items = Array(report.strings.lazy.filter { query.isEmpty || $0.text.localizedCaseInsensitiveContains(query) }.prefix(2000))
                    List(items) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.text).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                            Text("VA \(hex(item.address)) • file \(hex(item.fileOffset))").font(.caption2).foregroundStyle(.secondary)
                        }
                    }.searchable(text: $query, prompt: "Поиск ASCII-строк в __cstring")
                } else { EmptyHint(text: "Сначала открой файл.") }
            }.navigationTitle("Строки")
        }
    }
}
private struct SymbolsView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var query = ""
    var body: some View {
        NavigationStack {
            Group {
                if let report = analysis.report {
                    let items = Array(report.symbols.lazy.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) }.prefix(2000))
                    List(Array(items.enumerated()), id: \.offset) { _, item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.name).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                            Text(item.defined ? "VA \(hex(item.address)) • RVA \(report.relative(item.address))" : "undefined / import")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }.searchable(text: $query, prompt: "Поиск символа")
                } else { EmptyHint(text: "Сначала открой файл.") }
            }.navigationTitle("Символы")
        }
    }
}
private struct HexView: View {
    @EnvironmentObject private var analysis: AnalysisService
    @State private var input = "0x0"
    @State private var offset: UInt64 = 0
    private var dump: String {
        guard let data = analysis.data, offset < UInt64(data.count) else { return "Нет данных по этому смещению." }
        let end = min(UInt64(data.count), offset + 512)
        var lines: [String] = []
        var pos = offset
        while pos < end {
            let stop = min(end, pos + 16)
            let bytes = data[Int(pos)..<Int(stop)]
            let hexBytes = bytes.map { String(format: "%02X", $0) }.joined(separator: " ")
            let ascii = bytes.map { $0 >= 32 && $0 < 127 ? String(UnicodeScalar($0)) : "." }.joined()
            lines.append("\(String(format: "%08llX", pos))  \(hexBytes.padding(toLength: 47, withPad: " ", startingAt: 0))  \(ascii)")
            pos = stop
        }
        return lines.joined(separator: "\n")
    }
    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    TextField("File offset", text: $input).textInputAutocapitalization(.never).autocorrectionDisabled().font(.system(.body, design: .monospaced))
                    Button("Перейти") {
                        let raw = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        let value = raw.hasPrefix("0x") ? UInt64(raw.dropFirst(2), radix: 16) : UInt64(raw, radix: 10)
                        if let value { offset = value } else { analysis.error = "Введи file offset в десятичном виде или с префиксом 0x." }
                    }
                }.padding(.horizontal)
                ScrollView([.vertical, .horizontal]) {
                    Text(dump).font(.system(.caption2, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal)
                }
                HStack {
                    Button("−512") { offset = offset >= 512 ? offset - 512 : 0; input = hex(offset) }
                    Spacer()
                    Button("+512") {
                        if let data = analysis.data, offset < UInt64(data.count), UInt64(data.count) - offset > 512 { offset += 512; input = hex(offset) }
                    }
                }.padding()
            }
            .navigationTitle("Hex")
        }
    }
}
