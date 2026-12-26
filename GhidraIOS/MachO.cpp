#include "CoreBridge.h"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr uint32_t CPU_ARM64 = 0x0100000cU;
constexpr uint32_t MH_MAGIC_64 = 0xfeedfacfU;
constexpr uint32_t LC_SEGMENT_64 = 0x19U, LC_SYMTAB = 0x2U;
constexpr uint32_t LC_UUID = 0x1bU, LC_FUNCTION_STARTS = 0x26U;
constexpr uint32_t LC_ENCRYPTION_INFO = 0x21U, LC_ENCRYPTION_INFO_64 = 0x2cU;
constexpr size_t MAX_SECTIONS = 4096, MAX_SYMBOLS = 12000, MAX_FUNCTIONS = 20000, MAX_STRINGS = 5000;

bool range(uint64_t off, uint64_t len, uint64_t total) { return off <= total && len <= total - off; }
bool addok(uint64_t a, uint64_t b, uint64_t &out) {
    if (b > std::numeric_limits<uint64_t>::max() - a) return false;
    out = a + b; return true;
}
struct Reader {
    const uint8_t *p; uint64_t n;
    void check(uint64_t off, uint64_t size) const {
        if (!range(off, size, n)) throw std::runtime_error("Данные Mach-O выходят за границы файла");
    }
    uint8_t u8(uint64_t off) const { check(off, 1); return p[off]; }
    uint32_t u32(uint64_t off, bool big = false) const {
        check(off, 4); uint32_t v = 0;
        if (big) for (unsigned i = 0; i < 4; ++i) v = (v << 8) | p[off + i];
        else for (unsigned i = 0; i < 4; ++i) v |= uint32_t(p[off + i]) << (8 * i);
        return v;
    }
    uint64_t u64(uint64_t off, bool big = false) const {
        check(off, 8); uint64_t v = 0;
        if (big) for (unsigned i = 0; i < 8; ++i) v = (v << 8) | p[off + i];
        else for (unsigned i = 0; i < 8; ++i) v |= uint64_t(p[off + i]) << (8 * i);
        return v;
    }
    std::string name(uint64_t off, uint64_t maxlen) const {
        check(off, maxlen); std::string s;
        for (uint64_t i = 0; i < maxlen && p[off + i]; ++i) {
            uint8_t c = p[off + i]; s.push_back(c >= 32 && c < 127 ? char(c) : '?');
        }
        return s;
    }
};
std::string json(const std::string &s) {
    std::ostringstream o; o << '"';
    static constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o << '\\' << char(c);
        else if (c < 32) o << "\\u00" << hex[c >> 4] << hex[c & 15];
        else o << char(c);
    }
    return o.str() + '"';
}
struct Section { std::string segment, name; uint64_t address, size, fileOffset; bool executable, fileBacked; };
struct Symbol { std::string name; uint64_t address; bool defined; };
struct Function { std::string name, source, section; uint64_t address, size, fileOffset; };
struct Literal { std::string text; uint64_t address, fileOffset; };
struct Model {
    std::string arch = "arm64", uuid = "—";
    uint64_t sliceOffset = 0, sliceSize = 0, imageBase = 0, cryptOffset = 0, cryptSize = 0;
    uint32_t fileType = 0, flags = 0, cryptId = 0;
    bool hasImageBase = false;
    std::vector<Section> sections; std::vector<Symbol> symbols; std::vector<Function> functions;
    std::vector<Literal> strings; std::vector<std::string> warnings;
};

Model parse(const uint8_t *data, size_t count) {
    if (!data || count < 32) throw std::runtime_error("Файл слишком короткий для Mach-O");
    Reader all{data, count}; Model m; m.sliceSize = count;
    const uint32_t magicBE = all.u32(0, true);
    if (magicBE == 0xcafebabeU || magicBE == 0xcafebabfU ||
        magicBE == 0xbebafecaU || magicBE == 0xbfbafecaU) {
        bool big = magicBE == 0xcafebabeU || magicBE == 0xcafebabfU;
        bool fat64 = magicBE == 0xcafebabfU || magicBE == 0xbfbafecaU;
        uint32_t n = all.u32(4, big); uint64_t entrySize = fat64 ? 32 : 20;
        if (!n || n > 128 || !range(8, uint64_t(n) * entrySize, count))
            throw std::runtime_error("Повреждён заголовок FAT Mach-O");
        bool found = false;
        for (uint32_t i = 0; i < n; ++i) {
            uint64_t at = 8 + uint64_t(i) * entrySize;
            if (all.u32(at, big) != CPU_ARM64) continue;
            uint64_t off = fat64 ? all.u64(at + 8, big) : all.u32(at + 8, big);
            uint64_t len = fat64 ? all.u64(at + 16, big) : all.u32(at + 12, big);
            if (!range(off, len, count) || len < 32) throw std::runtime_error("Повреждён ARM64 slice");
            m.sliceOffset = off; m.sliceSize = len; found = true; break;
        }
        if (!found) throw std::runtime_error("В FAT-файле нет ARM64 slice");
    }
    Reader f{data + m.sliceOffset, m.sliceSize};
    if (f.u32(0) != MH_MAGIC_64 || f.u32(4) != CPU_ARM64)
        throw std::runtime_error("Поддерживается little-endian Mach-O arm64/arm64e");
    if ((f.u32(8) & 0x00ffffffU) == 2) m.arch = "arm64e";
    m.fileType = f.u32(12); uint32_t ncmds = f.u32(16), cmdBytes = f.u32(20); m.flags = f.u32(24);
    if (!range(32, cmdBytes, f.n) || ncmds > cmdBytes / 8)
        throw std::runtime_error("Повреждены load commands");
    uint64_t symOff = 0, nSyms = 0, strOff = 0, strSize = 0, fnOff = 0, fnSize = 0;
    bool haveSym = false, haveFn = false, haveBase = false;
    uint64_t commandEnd = 32 + uint64_t(cmdBytes), cmd = 32;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (!range(cmd, 8, commandEnd)) throw std::runtime_error("Обрезан load command");
        uint32_t type = f.u32(cmd), sz = f.u32(cmd + 4);
        if (sz < 8 || !range(cmd, sz, commandEnd)) throw std::runtime_error("Неверный размер load command");
        if (type == LC_SEGMENT_64) {
            if (sz < 72) throw std::runtime_error("Обрезан LC_SEGMENT_64");
            std::string segment = f.name(cmd + 8, 16);
            uint64_t vmaddr = f.u64(cmd + 24), vmsize = f.u64(cmd + 32);
            uint64_t fileoff = f.u64(cmd + 40), filesize = f.u64(cmd + 48), end = 0;
            uint32_t ns = f.u32(cmd + 64);
            if (!addok(vmaddr, vmsize, end) || !range(fileoff, filesize, f.n) ||
                ns > MAX_SECTIONS || uint64_t(ns) * 80 > uint64_t(sz) - 72)
                throw std::runtime_error("Повреждён сегмент Mach-O");
            if (segment == "__TEXT") { m.imageBase = vmaddr; m.hasImageBase = true; haveBase = true; }
            for (uint32_t j = 0; j < ns; ++j) {
                if (m.sections.size() == MAX_SECTIONS) throw std::runtime_error("Слишком много секций");
                uint64_t s = cmd + 72 + uint64_t(j) * 80;
                Section sec{f.name(s + 16, 16), f.name(s, 16), f.u64(s + 32), f.u64(s + 40), f.u32(s + 48), false, true};
                uint32_t attrs = f.u32(s + 64), kind = attrs & 0xffU;
                sec.executable = (attrs & 0x80000400U) != 0 || sec.name == "__text";
                sec.fileBacked = kind != 1 && kind != 0xc && kind != 0x12;
                uint64_t ignored = 0;
                if (!addok(sec.address, sec.size, ignored) ||
                    sec.address < vmaddr || !range(sec.address - vmaddr, sec.size, vmsize) ||
                    (sec.fileBacked && sec.size &&
                     (!range(sec.fileOffset, sec.size, f.n) || sec.fileOffset < fileoff ||
                      !range(sec.fileOffset - fileoff, sec.size, filesize))))
                    throw std::runtime_error("Повреждена секция Mach-O");
                m.sections.push_back(sec);
            }
        } else if (type == LC_SYMTAB) {
            if (sz < 24) throw std::runtime_error("Обрезан LC_SYMTAB");
            symOff = f.u32(cmd + 8); nSyms = f.u32(cmd + 12);
            strOff = f.u32(cmd + 16); strSize = f.u32(cmd + 20); haveSym = true;
        } else if (type == LC_FUNCTION_STARTS) {
            if (sz < 16) throw std::runtime_error("Обрезан LC_FUNCTION_STARTS");
            fnOff = f.u32(cmd + 8); fnSize = f.u32(cmd + 12); haveFn = true;
        } else if (type == LC_UUID) {
            if (sz < 24) throw std::runtime_error("Обрезан LC_UUID");
            std::ostringstream u; u << std::hex << std::uppercase << std::setfill('0');
            for (int j = 0; j < 16; ++j) { if (j == 4 || j == 6 || j == 8 || j == 10) u << '-'; u << std::setw(2) << unsigned(f.u8(cmd + 8 + j)); }
            m.uuid = u.str();
        } else if (type == LC_ENCRYPTION_INFO || type == LC_ENCRYPTION_INFO_64) {
            if (sz < 20) throw std::runtime_error("Обрезан LC_ENCRYPTION_INFO");
            m.cryptOffset = f.u32(cmd + 8); m.cryptSize = f.u32(cmd + 12); m.cryptId = f.u32(cmd + 16);
            if (m.cryptId && !range(m.cryptOffset, m.cryptSize, f.n))
                throw std::runtime_error("Некорректный диапазон зашифрованных данных");
        }
        cmd += sz;
    }
    if (m.cryptId) m.warnings.push_back("В файле есть зашифрованный диапазон; его инструкции не декодируются.");
    if (haveSym) {
        if (nSyms > std::numeric_limits<uint64_t>::max() / 16 ||
            !range(symOff, nSyms * 16, f.n) || !range(strOff, strSize, f.n))
            throw std::runtime_error("Повреждена таблица символов");
        uint64_t scanCount = std::min<uint64_t>(nSyms, 1000000);
        if (scanCount < nSyms) m.warnings.push_back("Просмотрен только первый миллион символов.");
        for (uint64_t i = 0; i < scanCount; ++i) {
            uint64_t s = symOff + i * 16; uint32_t index = f.u32(s); uint8_t type = f.u8(s + 4);
            if ((type & 0xe0U) || index == 0 || index >= strSize) continue;
            std::string name = f.name(strOff + index, std::min<uint64_t>(strSize - index, 512));
            if (name.empty()) continue;
            bool defined = (type & 0x0eU) == 0x0eU;
            m.symbols.push_back({name, f.u64(s + 8), defined});
            if (m.symbols.size() >= MAX_SYMBOLS) { m.warnings.push_back("Список символов ограничен 12000 записями."); break; }
        }
    }
    std::map<uint64_t, std::string> definedNames;
    for (const auto &s : m.symbols) if (s.defined && s.address) definedNames.emplace(s.address, s.name);
    auto executableSection = [&](uint64_t addr) -> const Section * {
        for (const auto &s : m.sections)
            if (s.executable && s.fileBacked && addr >= s.address && addr - s.address < s.size) return &s;
        return nullptr;
    };
    std::map<uint64_t, std::string> starts;
    if (haveFn && haveBase) {
        if (!range(fnOff, fnSize, f.n)) throw std::runtime_error("Повреждён LC_FUNCTION_STARTS");
        uint64_t pos = fnOff, end = fnOff + fnSize, address = m.imageBase;
        while (pos < end && starts.size() < MAX_FUNCTIONS) {
            uint64_t delta = 0; unsigned shift = 0; bool terminated = false;
            for (unsigned k = 0; k < 10 && pos < end; ++k) {
                uint8_t b = f.u8(pos++);
                if (shift == 63 && (b & 0x7eU)) throw std::runtime_error("Переполнение ULEB128");
                delta |= uint64_t(b & 0x7fU) << shift;
                if (!(b & 0x80U)) { terminated = true; break; }
                shift += 7;
            }
            if (!terminated) throw std::runtime_error("Обрезан ULEB128 в LC_FUNCTION_STARTS");
            if (!delta) break;
            if (!addok(address, delta, address)) throw std::runtime_error("Переполнение адреса функции");
            if (executableSection(address)) starts.emplace(address, "LC_FUNCTION_STARTS");
        }
        if (starts.size() >= MAX_FUNCTIONS) m.warnings.push_back("Список функций ограничен 20000 записями.");
    } else if (haveFn) m.warnings.push_back("Не найден __TEXT: LC_FUNCTION_STARTS не прочитан.");
    if (starts.empty()) {
        for (const auto &s : m.symbols) {
            if (starts.size() >= MAX_FUNCTIONS) break;
            if (s.defined && executableSection(s.address)) starts.emplace(s.address, "symbol");
        }
    }
    if (starts.empty()) {
        for (const auto &s : m.sections) if (s.executable && s.fileBacked && s.size) {
            starts.emplace(s.address, "section"); break;
        }
        if (!starts.empty()) m.warnings.push_back("Функции не обнаружены: открыт линейный просмотр секции.");
    }
    for (auto it = starts.begin(); it != starts.end(); ++it) {
        const Section *s = executableSection(it->first); if (!s) continue;
        uint64_t remaining = s->size - (it->first - s->address);
        auto next = std::next(it);
        if (next != starts.end() && next->first > it->first) remaining = std::min(remaining, next->first - it->first);
        uint64_t globalOffset = m.sliceOffset + s->fileOffset + (it->first - s->address);
        auto name = definedNames.find(it->first);
        std::ostringstream autoName; autoName << (it->second == "section" ? "section_" : "sub_") << std::hex << it->first;
        m.functions.push_back({name == definedNames.end() ? autoName.str() : name->second,
                               it->second, s->segment + "," + s->name, it->first, remaining, globalOffset});
    }
    for (const auto &s : m.sections) {
        if (!s.fileBacked || s.name != "__cstring") continue;
        if (m.cryptId && s.fileOffset < m.cryptOffset + m.cryptSize &&
            m.cryptOffset < s.fileOffset + s.size) {
            m.warnings.push_back("Секция __cstring пересекает зашифрованные данные и пропущена.");
            continue;
        }
        uint64_t i = 0;
        while (i < s.size && m.strings.size() < MAX_STRINGS) {
            uint64_t begin = i;
            while (i < s.size && f.u8(s.fileOffset + i) >= 32 && f.u8(s.fileOffset + i) < 127) ++i;
            uint64_t len = i - begin;
            if (len >= 4 && (begin == 0 || f.u8(s.fileOffset + begin - 1) == 0) &&
                i < s.size && f.u8(s.fileOffset + i) == 0) {
                m.strings.push_back({f.name(s.fileOffset + begin, std::min<uint64_t>(len, 256)),
                                     s.address + begin, m.sliceOffset + s.fileOffset + begin});
            }
            if (i == begin) ++i;
        }
        if (m.strings.size() >= MAX_STRINGS) { m.warnings.push_back("Список строк ограничен 5000 записями."); break; }
    }
    return m;
}

std::string serialize(const Model &m) {
    std::ostringstream o;
    o << "{\"arch\":" << json(m.arch) << ",\"uuid\":" << json(m.uuid)
      << ",\"sliceOffset\":" << m.sliceOffset << ",\"sliceSize\":" << m.sliceSize
      << ",\"imageBase\":" << m.imageBase << ",\"hasImageBase\":" << (m.hasImageBase ? "true" : "false")
      << ",\"fileType\":" << m.fileType << ",\"flags\":" << m.flags
      << ",\"cryptOffset\":" << m.cryptOffset << ",\"cryptSize\":" << m.cryptSize << ",\"cryptId\":" << m.cryptId;
    o << ",\"sections\":[";
    for (size_t i = 0; i < m.sections.size(); ++i) { const auto &s = m.sections[i]; if (i) o << ',';
        o << "{\"segment\":" << json(s.segment) << ",\"name\":" << json(s.name) << ",\"address\":" << s.address
          << ",\"size\":" << s.size << ",\"fileOffset\":" << (m.sliceOffset + s.fileOffset)
          << ",\"executable\":" << (s.executable ? "true" : "false") << ",\"fileBacked\":" << (s.fileBacked ? "true" : "false") << '}'; }
    o << "],\"symbols\":[";
    for (size_t i = 0; i < m.symbols.size(); ++i) { const auto &s = m.symbols[i]; if (i) o << ',';
        o << "{\"name\":" << json(s.name) << ",\"address\":" << s.address << ",\"defined\":" << (s.defined ? "true" : "false") << '}'; }
    o << "],\"functions\":[";
    for (size_t i = 0; i < m.functions.size(); ++i) { const auto &f = m.functions[i]; if (i) o << ',';
        o << "{\"name\":" << json(f.name) << ",\"source\":" << json(f.source) << ",\"section\":" << json(f.section)
          << ",\"address\":" << f.address << ",\"size\":" << f.size << ",\"fileOffset\":" << f.fileOffset << '}'; }
    o << "],\"strings\":[";
    for (size_t i = 0; i < m.strings.size(); ++i) { const auto &s = m.strings[i]; if (i) o << ',';
        o << "{\"text\":" << json(s.text) << ",\"address\":" << s.address << ",\"fileOffset\":" << s.fileOffset << '}'; }
    o << "],\"warnings\":[";
    for (size_t i = 0; i < m.warnings.size(); ++i) { if (i) o << ','; o << json(m.warnings[i]); }
    return o.str() + "]}";
}
char *copyString(const std::string &s) {
    char *result = static_cast<char *>(std::malloc(s.size() + 1));
    if (result) std::memcpy(result, s.c_str(), s.size() + 1);
    return result;
}
}
extern "C" char *gi_analyze(const uint8_t *data, size_t size) {
    try { return copyString(serialize(parse(data, size))); }
    catch (const std::exception &e) { try { return copyString("{\"error\":" + json(e.what()) + "}"); } catch (...) { return nullptr; } }
    catch (...) { return nullptr; }
}
extern "C" void gi_free(char *pointer) { std::free(pointer); }
