#include"yara_scanner.h"
#include "analyzer.h"
#include "disass.h"
#include "types.h"
#include <unordered_set>
#include <algorithm>
#include<format>
#include<unordered_map>
struct BehaviorRule {
    std::vector<std::string> required_apis;
    std::string alert_message;
    int weight;
	int id;//1 - сеть, 2 - реестр, 3 - кейлоггер, 4 - инжект, 5 - выделение памяти в чужой процесс, 6 - сбор процессов, 7 - работа с контекстом потока
};
struct IndicatorRule {
    std::string_view pattern;
    std::string_view category;
    int weigh;
};
inline const std::unordered_map<int, std::vector<IndicatorRule>> kStringPatternsById = {
    {1, {
        {"http://",           "HTTP URL",           10},
        {"https://",          "HTTPS URL",          10},
        {"ftp://",            "FTP URL",             5},
        {"Mozilla/",          "HTTP User-Agent",     5},
        {"Content-Type:",     "HTTP Header",         5},
    }},
    {2, {
        {"CurrentVersion\\Run",            "Registry Run key",      25},
        {"CurrentVersion\\RunOnce",        "Registry RunOnce key",  25},
        {"Image File Execution Options",   "IFEO persistence",      25},
        {"HKEY_LOCAL_MACHINE",             "HKLM path",              5},
        {"HKEY_CURRENT_USER",              "HKCU path",              5},
    }},
    {3, {
        {"[VK_",              "Virtual Key tag",     15},
        {"[KEY",              "Keystroke log tag",   15},
        {"keylog",            "Keylogger keyword",   20},
        {"[BACKSPACE]",       "Key name marker",     15},
        {"[ENTER]",           "Key name marker",     15},
    }},
    {4, {
        {"NtUnmapViewOfSection", "Process Hollowing", 25},
        {"ZwUnmapViewOfSection", "Process Hollowing", 25},
        {"RtlCreateUserThread",  "Remote thread API", 20},
        {"ntdll.dll",            "Low-level NT API",   5},
        {"kernel32.dll",         "Win32 core module",  3},
    }},
    {5, {
        {"PAGE_EXECUTE_READWRITE", "RWX memory flag",   20},
        {"MEM_COMMIT",             "Memory alloc flag",  5},
        {"MEM_RESERVE",            "Memory alloc flag",  5},
        {"shellcode",              "Payload keyword",   20},
    }},
    {6, {
        {"tasklist",          "Process enum cmd",    15},
        {"wmic process",      "WMI process query",   15},
        {"SELECT * FROM Win32_Process", "WMI query",   20},
        {"\\\\.\\pipe\\",     "Named pipe path",     10},
    }},
    {7, {
        {"CONTEXT_FULL",      "Thread context flag", 15},
        {"CONTEXT_CONTROL",   "Thread context flag", 10},
        {"GetThreadContext",  "Thread context API",  15},
        {"SetThreadContext",  "Thread context API",  20},
    }},
};
;
void check_string(const RawFileData& raw_data, AnalysisResult& result,int id) {
	const auto& patterns = kStringPatternsById.find(id);
	if (patterns == kStringPatternsById.end()) {
		return; // Нет правил для данного идентификатора
	}
    int hint = 0;
	for (const auto& str : raw_data.raw_strings) {
		for (const auto& rule : patterns->second) {
			if (str.find(rule.pattern) != std::string::npos) {
				result.alerts.push_back(std::format("Обнаружена строка [{}] в секции .rdata, соответствующая категории [{}]", str, rule.category));
				result.risk_score += rule.weigh;
                hint++;
                break;
            }
		}
        if (hint >= 5) {
            break;
        }
    }
}
void packed_check(const RawFileData& raw_data, AnalysisResult& result) {
    for (int i = 0;i < raw_data.section_count;i++) {
        if (raw_data.section_virtual_size > raw_data.section_size) {
            result.section_packed_info.packed.push_back(1);
        }
    }
}
void check_entropy_sec(const RawFileData& raw_data, AnalysisResult& result) {
    for (const SectionEntropyData& sec_data : raw_data.sections_entropy) {
        const std::string& name = sec_data.section_name;
        const EntropyComparison& comp = sec_data.comparison;

        double all_ent = comp.entropy_all;
        double ex_all_ent = comp.entropy_no_null;

        // Порядок вычитания исправлен: без нулей энтропия выше
        if ((ex_all_ent - all_ent) > 1.5 && ex_all_ent > 7.0) {
            result.section_packed_info.sec_name.push_back(name);
            result.alerts.push_back("Секция " + name + " маскирует высокую энтропию!");
            result.risk_score += 30;
        }

        for (const MatchResult& match : sec_data.found_signatures) {
            if (match.found) {
                if (match.type == EntropyFinding::ImagePng || match.type == EntropyFinding::ImageJpg) {
                    result.alerts.push_back("В секции " + name + " найдена сигнатура картинки на смещении 0x" + std::to_string(match.offset));
                }
                else if (match.type == EntropyFinding::CompressedZlib) {
                    result.alerts.push_back("В секции " + name + " найдена сигнатура архива на смещении 0x" + std::to_string(match.offset));
                }
                else if (match.type == EntropyFinding::EncryptedPayload || match.type == EntropyFinding::PackedCode) {
                    result.alerts.push_back("В секции " + name + " найден упакованный код на смещении 0x" + std::to_string(match.offset));
                }
            }
        }
    }
}

void check_tls_callbacks(const RawFileData& raw_data, AnalysisResult& result) {
    const auto& tls = raw_data.tls_info;
    if (tls.addr.empty()) {
        return;
    }
    result.alerts.push_back(
        std::format("Обнаружена секция TLS с {} callback-адресами", tls.addr.size())
    );

    for (size_t i = 0; i < tls.addr.size(); ++i) {
        uint64_t cb_addr = tls.addr[i];
        if (cb_addr != raw_data.entry_point) {
            result.risk_score += 25;
            result.alerts.push_back(
                std::format("Подозрительный TLS Callback [{}]: адрес 0x{:X} исполняется ДО точки входа (0x{:X})",
                    i, cb_addr, raw_data.entry_point)
            );
        }
    }
    if (tls.addr.size() > 1) {
        result.risk_score += 20;
        result.alerts.push_back("Высокий риск: Найдено несколько TLS Callbacks! Вероятна скрытая инициализация или антиотладка.");
    }
}
void check_initial_func(const RawFileData& raw_data, AnalysisResult& result) {
    std::unordered_set<std::string> import(raw_data.imported_functions.begin(), raw_data.imported_functions.end());

    const std::vector<BehaviorRule> rules = {
        {
            {"OpenProcess", "WriteProcessMemory", "CreateRemoteThread"},
            "Критическая угроза: Обнаружена классическая цепочка внедрения кода (Process Injection)!",
            60,4
        },
        {
            {"VirtualAllocEx", "WriteProcessMemory"},
            "Подозрение на выделение и запись памяти в сторонний процесс.",
            30,5
        },
        {
            {"CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW"},
            "Подозрительная активность: Программа собирает список запущенных процессов в системе.",
            15,6
        },
        {
            {"GetAsyncKeyState", "SetWindowsHookExW"},
            "Аномалия: Обнаружен импорт функций, характерных для кейлоггеров (перехват ввода).",
            40,3
        },
        {
            {"InternetOpenW", "InternetOpenUrlW", "InternetReadFile"},
            "Связка сетевой активности: Программа способна скрытно скачивать файлы из сети (Возможен дроппер).",
            25,1
        },
        {
            {"GetThreadContext","QueueUserAPC","SetThreadContext"},
            "Программа работает с контекстом потока, возможно изменeние RIP.",
			25,7
        },
        {
            {"CreateTimerQueueTimer","Sleep"},//тут важно понимать что я не проверяю выделяется память или нет, считаем что такой набор функций странный
            "Возможное выполнение полезной нагрузки по через RTC в секции .text",
           10,7
        }, 
        // Автозагрузка / модификация ключей реестра (базовый сигнал по API)
        {
        { "RegOpenKeyExW", "RegSetValueExW" },
            "Подозрение на запись в реестр: программа открывает ключ и изменяет значение.",
              15,2
        },
        {
        {"RegCreateKeyExW", "RegSetValueExW"},
        "Создание и запись ключа реестра (часто используется для закрепления в системе).",
              20,2
        },
    {
        {"RegOpenKeyExA", "RegSetValueExA"},
        "Подозрение на запись в реестр (ASCII API): открытие ключа и изменение параметра.",
              15,2
       },
    };

    for (const auto& rule : rules) {
        bool all_matches = true;
        for (const auto& api : rule.required_apis) {
            if (import.find(api) == import.end()) {
                all_matches = false;
                break;
            }
        }
        if (all_matches) {
			check_string(raw_data, result, rule.id); // Проверяем строки только если не все API найдены
            result.risk_score += rule.weight;
            result.alerts.push_back(rule.alert_message);
        }
    }
}

namespace analyzer {
    AnalysisResult analyze(const RawFileData& raw_data) {
        AnalysisResult result;

        // Последовательно наполняем один и тот же объект result
        check_initial_func(raw_data, result);
        check_entropy_sec(raw_data, result);
        check_tls_callbacks(raw_data, result);
        packed_check(raw_data, result);
        result.ASM_SCAN = disass::CapDiss(raw_data, result);
        YaraScanner yara;
        yara.load_from_resource();
        yara.scan_buffer(raw_data.raw_bytes.data(), raw_data.raw_bytes.size(), result);
        // Гарантируем, что риск не превысит 100%
        result.risk_score = std::min(100, result.risk_score);
    
        return result;
    }
} // namespace analyzeralyzer