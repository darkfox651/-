#include "ui_views.h"
#include "ui_theme.h"
#include "../core/parser.h"
#include "../core/analyzer.h"
#include "../core/save.h"
#include <commdlg.h>
#include <algorithm>
#include <exception>
#include <format>
#include <unordered_set>

namespace {

    bool DrawThemeToggleButton(bool light_theme) {
        const char* label = light_theme ? "Темная тема" : "Светлая тема";
        const bool clicked = ImGui::Button(light_theme ? "##switch-to-dark" : "##switch-to-light", ImVec2(150.0f, 0.0f));
        const ImVec2 min = ImGui::GetItemRectMin();
        const ImVec2 max = ImGui::GetItemRectMax();
        const float center_y = (min.y + max.y) * 0.5f;
        const ImVec2 icon_center(min.x + 21.0f, center_y);
        const ImU32 icon_color = IM_COL32(242, 153, 74, 255);
        ImDrawList* draw_list = ImGui::GetWindowDrawList();

        if (light_theme) {
            draw_list->AddCircleFilled(icon_center, 7.0f, icon_color);
            const ImU32 button_color = ImGui::GetColorU32(
                ImGui::IsItemActive() ? ImGuiCol_ButtonActive :
                ImGui::IsItemHovered() ? ImGuiCol_ButtonHovered : ImGuiCol_Button);
            draw_list->AddCircleFilled(ImVec2(icon_center.x + 3.5f, icon_center.y - 3.5f), 7.0f, button_color);
        }
        else {
            static const ImVec2 rays[] = {
                ImVec2(-1.0f, 0.0f), ImVec2(1.0f, 0.0f),
                ImVec2(0.0f, -1.0f), ImVec2(0.0f, 1.0f),
                ImVec2(-0.707f, -0.707f), ImVec2(0.707f, -0.707f),
                ImVec2(-0.707f, 0.707f), ImVec2(0.707f, 0.707f)
            };
            for (const ImVec2& ray : rays) {
                const ImVec2 start(icon_center.x + ray.x * 8.0f, icon_center.y + ray.y * 8.0f);
                const ImVec2 end(icon_center.x + ray.x * 11.0f, icon_center.y + ray.y * 11.0f);
                draw_list->AddLine(start, end, icon_color, 2.0f);
            }
            draw_list->AddCircleFilled(icon_center, 5.0f, icon_color);
        }

        const ImVec2 text_size = ImGui::CalcTextSize(label);
        draw_list->AddText(
            ImVec2(min.x + 40.0f, center_y - text_size.y * 0.5f),
            ImGui::GetColorU32(ImGuiCol_Text),
            label
        );
        return clicked;
    }

    const char* ExplainFinding(std::string_view finding) {
        if (finding.find("Process Injection") != std::string_view::npos ||
            finding.find("внедрения кода") != std::string_view::npos) {
            return "Внедрение кода — попытка поместить или выполнить код в другом процессе. Анализатор заметил сочетание импортированных функций, но не подтверждает, что они действительно вызываются.";
        }
        if (finding.find("выделению и записи памяти") != std::string_view::npos) {
            return "VirtualAllocEx и WriteProcessMemory позволяют выделить память и записывать данные в другом процессе. Эти функции используют и некоторые легитимные средства администрирования и отладки.";
        }
        if (finding.find("список запущенных процессов") != std::string_view::npos) {
            return "Снимок списка процессов помогает программе перечислять запущенные приложения. Это может быть обычной функцией диспетчера задач или системной утилиты.";
        }
        if (finding.find("кейлоггер") != std::string_view::npos) {
            return "GetAsyncKeyState и Windows Hooks могут отслеживать ввод с клавиатуры. Срабатывание основано на импортах и не доказывает запись или передачу нажатий.";
        }
        if (finding.find("скачивать файлы") != std::string_view::npos) {
            return "Найден набор функций для сетевых запросов и чтения ответа. Он встречается у обновляторов и сетевых приложений, поэтому сам по себе не подтверждает загрузку вредоносного файла.";
        }
        if (finding.find("контекстом потока") != std::string_view::npos) {
            return "Контекст потока содержит его регистры и состояние выполнения. Чтение или изменение контекста бывает нужно отладчикам и системным инструментам.";
        }
        if (finding.find("RTC") != std::string_view::npos || finding.find("полезной нагрузки") != std::string_view::npos) {
            return "Таймерная функция в сочетании со Sleep может использоваться для отложенных действий, но такая комбинация встречается и в обычных программах. Реальное выполнение кода здесь не проверяется.";
        }
        if (finding.find("энтропию") != std::string_view::npos || finding.find("энтропия") != std::string_view::npos) {
            return "Энтропия оценивает разнообразие байтов. Высокое значение или его изменение может быть связано со сжатием, шифрованием или обычными данными и не доказывает наличие упаковщика.";
        }
        if (finding.find("сигнатура картинки") != std::string_view::npos) {
            return "Сигнатура — характерная последовательность байтов в начале известного формата данных. В секции программы может лежать встроенное изображение; это не обязательно угроза.";
        }
        if (finding.find("сигнатура архива") != std::string_view::npos) {
            return "В секции обнаружены байты, похожие на заголовок архива или сжатых данных. Это может быть встроенный ресурс, а не скрытая вредоносная нагрузка.";
        }
        if (finding.find("упакованный код") != std::string_view::npos ||
            finding.find("упакован") != std::string_view::npos) {
            return "Пакер сжимает или преобразует код и данные, затрудняя анализ. Упаковка встречается и в легитимном ПО; вывод основан на ограниченных эвристических признаках.";
        }
        if (finding.find("TLS") != std::string_view::npos || finding.find("Callback") != std::string_view::npos) {
            return "TLS Callback — функция, которую загрузчик Windows может вызвать до обычной точки входа. Это поддерживаемый механизм Windows, используемый не только вредоносными программами.";
        }
        if (finding.find("обфусцирован") != std::string_view::npos ||
            finding.find("ollwm") != std::string_view::npos ||
            finding.find("OLLVM") != std::string_view::npos) {
            return "Обфускация преобразует код, чтобы усложнить его чтение. Оценка основана на соотношении машинных инструкций и может ошибочно отметить необычный или оптимизированный код.";
        }
        if (finding.find("syscall") != std::string_view::npos ||
            finding.find("Syscall") != std::string_view::npos) {
            return "Прямой syscall — низкоуровневый переход из программы в ядро Windows. Анализатор ищет характерный шаблон инструкций; сам по себе он не доказывает обход защиты.";
        }
        if (finding.find("NOP slide") != std::string_view::npos) {
            return "NOP slide — последовательность инструкций без полезного действия, иногда применяемая для управления потоком выполнения. Такие инструкции могут встречаться и в обычном коде.";
        }
        if (finding.find("PEB") != std::string_view::npos || finding.find("антиотлад") != std::string_view::npos) {
            return "PEB — служебная структура Windows с данными о процессе. Её чтение может использоваться для проверки окружения или отладки, но не является однозначным признаком вредоносности.";
        }
        if (finding.find("ROP") != std::string_view::npos) {
            return "ROP — техника построения цепочки из коротких фрагментов уже существующего кода. Анализатор считает похожие фрагменты; их наличие не означает, что цепочка используется или что произошла эксплуатация.";
        }
        return "Это эвристическое предупреждение: оно указывает на найденный признак, но не подтверждает вредоносность файла. Проверяйте его вместе с происхождением файла, подписью и другими результатами.";
    }

    void RenderFindingExplanation(std::string_view finding, int index) {
        ImGui::PushID(index);
        if (ImGui::TreeNode("Пояснение термина")) {
            ImGui::TextWrapped("%s", ExplainFinding(finding));
            ImGui::TreePop();
        }
        ImGui::PopID();
    }

    void RenderGlossaryTab(AppState& state) {
        struct Term {
            const char* name;
            const char* explanation;
        };
        static constexpr Term terms[] = {
            { "PE (Portable Executable)", "Формат исполняемых файлов Windows: .exe, .dll и некоторых драйверов." },
            { "Статический анализ", "Проверка структуры и содержимого файла без его запуска. Такой анализ не гарантирует обнаружение всех угроз." },
            { "Эвристика", "Правило, которое ищет подозрительные сочетания признаков. Срабатывание — повод разобраться, а не доказательство вредоносности." },
            { "Секция", "Часть PE-файла с отдельным назначением. Например, .text обычно содержит код, а .rdata — константы и данные." },
            { "Entry Point (точка входа)", "Адрес инструкции, с которой обычно начинается выполнение программы после загрузки Windows." },
            { "Импорт / API", "Функция Windows или другой библиотеки, которую файл может вызывать. Наличие импорта само по себе не означает, что функция действительно будет вызвана." },
            { "Энтропия", "Мера разнообразия байтов в секции. Высокое значение может встречаться у сжатых или зашифрованных данных, но само по себе не доказывает упаковку." },
            { "Упаковка / пакер", "Преобразование программы, часто сжатие или шифрование кода, которое затрудняет анализ. Легитимные программы тоже могут быть упакованы." },
            { "Цифровая подпись", "Криптографическая подпись издателя и целостности файла. Валидная подпись не гарантирует безопасность, а отсутствие подписи не доказывает вредоносность." },
            { "TLS Callback", "Функция, которую загрузчик Windows может вызвать до обычной точки входа. Приложения используют callbacks легитимно; подозрительность зависит от контекста." },
            { "Обфускация / OLLVM", "Преобразование кода для затруднения чтения и анализа. OLLVM — набор модификаций LLVM; похожие признаки могут возникать и по другим причинам." },
            { "Syscall / прямой syscall", "Низкоуровневый переход программы в ядро Windows. Низкоуровневый код может использовать его законно; инструмент отмечает только найденные шаблоны." },
            { "EDR", "Средство защиты конечных устройств, которое наблюдает за процессами и их поведением. Упоминание обхода EDR в предупреждении — описание подозреваемого шаблона, не подтверждение атаки." },
            { "Дизассемблирование", "Преобразование байтов машинного кода в текстовые инструкции процессора для анализа." },
            { "Anti-debug", "Приёмы обнаружения отладчика или затруднения отладки. Они встречаются как во вредоносных, так и в защитных или коммерческих программах." },
            { "ROP", "Return-Oriented Programming: техника построения цепочки из уже имеющихся фрагментов машинного кода. Поиск похожих фрагментов — эвристический признак, не доказательство эксплуатации." },
            { "Индекс риска", "Сводная оценка срабатываний анализатора от 0 до 100. Это ориентир для проверки, а не вероятность заражения и не вердикт антивируса." },
            { "Вредоносное ПО (malware)", "Общее название программ, созданных для нанесения вреда, кражи данных, скрытого наблюдения или несанкционированного управления системой." },
            { "Вирус", "Вид вредоносной программы, которая внедряет свои копии в другие файлы или программы и распространяется при их запуске." },
            { "Троян (троянская программа)", "Программа, которая выглядит полезной или безвредной, но скрывает нежелательные действия. В отличие от вируса, обычно не размножается сама." },
            { "Червь (worm)", "Вредоносная программа, способная распространять свои копии между системами, часто через сеть, без внедрения в файл-хозяин." },
            { "Ransomware (вымогатель)", "Вредоносное ПО, которое обычно шифрует или блокирует данные и требует плату за восстановление доступа. Не платите без консультации специалистов." },
            { "Spyware (шпионское ПО)", "Программа, которая скрытно собирает сведения о пользователе или устройстве и может передавать их третьим лицам." },
            { "Dropper (загрузчик)", "Компонент, предназначенный для доставки или установки других программ. Само наличие сетевых или файловых функций не доказывает, что файл является dropper." },
            { "Backdoor (чёрный ход)", "Скрытый или несанкционированный способ удалённого доступа к системе в обход обычных механизмов входа." },
            { "Botnet (ботнет)", "Сеть устройств, которыми удалённо управляют через вредоносное ПО. Заражённое устройство в такой сети часто называют ботом или узлом." },
            { "IOC (индикатор компрометации)", "Наблюдаемый признак возможного инцидента: например, хеш файла, адрес сервера или характерное имя. Отдельный IOC не всегда однозначен и может устаревать." },
            { "Ложное срабатывание (false positive)", "Безопасный файл ошибочно распознан как подозрительный. Эвристические правила особенно важно проверять по нескольким независимым источникам." },
            { "Ложноотрицательный результат (false negative)", "Опасный файл не был обнаружен проверкой. Отсутствие предупреждений не гарантирует безопасность." },
            { "Уязвимость", "Ошибка в программе или настройке, которую при определённых условиях можно использовать для нарушения безопасности." },
            { "CVE", "Общедоступный идентификатор опубликованной уязвимости. Наличие номера CVE помогает найти описание, но само по себе не означает, что конкретная система уязвима." },
            { "Эксплуатация (exploit)", "Использование уязвимости для достижения определённого эффекта, например выполнения кода или повышения привилегий." },
            { "Поверхность атаки", "Все доступные извне точки и функции, через которые можно взаимодействовать с системой и потенциально атаковать её." },
            { "Повышение привилегий", "Получение прав выше уже имеющихся, например переход от обычного пользователя к администратору." },
            { "Закрепление (persistence)", "Способы сохранить возможность запуска вредоносной программы после перезагрузки или повторного входа пользователя." },
            { "Песочница (sandbox)", "Ограниченная изолированная среда, в которой запускают или исследуют программу, снижая риск для основной системы." },
            { "Карантин", "Изолированное хранение подозрительного файла, чтобы он не запускался и не взаимодействовал с системой. Перемещайте туда файлы средствами доверенной защиты." },
            { "Хеш файла (SHA-256)", "Короткий цифровой отпечаток содержимого файла. Совпадение хешей помогает проверить, что файлы идентичны; хеш сам по себе не говорит, безопасен ли файл." },
            { "Белый список (allowlist)", "Список заранее разрешённых программ, издателей или действий. Всё, что не входит в список, может требовать дополнительной проверки." },
            { "Многоуровневая защита", "Использование нескольких независимых мер защиты, чтобы отказ одной меры не оставлял систему без защиты." },
            { "Минимальные привилегии", "Принцип выдавать пользователю или программе только те права, которые нужны для конкретной задачи." },
            { "Реагирование на инцидент", "Последовательность действий при подозрении на компрометацию: ограничить воздействие, сохранить сведения, проверить системы и восстановить их безопасно." },
            { "Сопоставление сигнатур", "Поиск известных последовательностей байтов или признаков. Изменённый файл может не совпасть с сигнатурой, а похожие байты могут встретиться случайно." },
            { "Поведенческий анализ", "Оценка действий программы во время выполнения. Этот анализатор в основном исследует файл статически и не наблюдает его поведение в системе." },
        };

        ImGui::TextWrapped("Краткие пояснения к показателям и предупреждениям анализатора. Результаты основаны на статических эвристиках и требуют оценки в контексте.");
        state.glossary_filter.Draw("Поиск терминов...");
        ImGui::Separator();
        ImGui::BeginChild("GlossaryEntries", ImVec2(0.0f, 0.0f), false);
        for (const Term& term : terms) {
            const std::string searchable = std::string(term.name) + " " + term.explanation;
            if (!state.glossary_filter.PassFilter(searchable.c_str())) {
                continue;
            }
            ImGui::TextColored(ui_theme::AccentCyan, "%s", term.name);
            ImGui::TextWrapped("%s", term.explanation);
            ImGui::Spacing();
        }
        ImGui::EndChild();
    }

    std::string OpenFileDialog(HWND owner) {
        char filename[MAX_PATH] = { 0 };
        OPENFILENAMEA ofn = { 0 };
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = "PE Executables (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0All Files (*.*)\0*.*\0";
        ofn.lpstrFile = filename;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_DONTADDTORECENT | OFN_FILEMUSTEXIST;
        return GetOpenFileNameA(&ofn) ? std::string(filename) : "";
    }

    // Безопасная проверка: упакована ли конкретная секция (packed > 0)
    bool IsSectionPacked(const RawFileData& raw, const AnalysisResult& res, size_t sec_idx) {
        const auto& p_info = res.section_packed_info;
        if (sec_idx < raw.section_names.size()) {
            const std::string& target = raw.section_names[sec_idx];
            size_t limit = std::min(p_info.sec_name.size(), p_info.packed.size());
            for (size_t k = 0; k < limit; ++k) {
                if (p_info.sec_name[k] == target && p_info.packed[k] > 0) {
                    return true;
                }
            }
        }
        // На случай если packed индексируется напрямую по всем секциям файла
        if (p_info.sec_name.empty() && sec_idx < p_info.packed.size()) {
            return p_info.packed[sec_idx] > 0;
        }
        return false;
    }

    int CountPackedSections(const AnalysisResult& res) {
        int count = 0;
        for (short int flag : res.section_packed_info.packed) {
            if (flag > 0) count++;
        }
        if (count == 0 && res.text_packed) count = 1;
        return count;
    }

    bool IsSuspiciousApi(const std::string& func) {
        static const std::unordered_set<std::string> watch_list = {
            "OpenProcess", "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
            "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
            "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
            "GetAsyncKeyState", "SetWindowsHookExW", "SetWindowsHookExA",
            "InternetOpenW", "InternetOpenA", "InternetOpenUrlW", "InternetReadFile",
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "LoadLibraryA", "LoadLibraryW", "GetProcAddress"
        };
        return watch_list.contains(func);
    }

    void RenderWelcomeScreen(HWND hwnd, AppState& state) {
        ImVec2 avail = ImGui::GetContentRegionAvail();
        float box_w = std::min(680.0f, std::max(0.0f, avail.x - 40.0f));
        float box_h = std::min(360.0f, std::max(0.0f, avail.y - 40.0f));

        ImGui::SetCursorPos(ImVec2((avail.x - box_w) * 0.5f, (avail.y - box_h) * 0.5f));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f, 16.0f));
        ImGui::BeginChild("WelcomeBox", ImVec2(box_w, box_h), true,
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

        const auto center_text = [](const char* text) {
            const float text_width = ImGui::CalcTextSize(text).x;
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - text_width) * 0.5f);
        };

        ImGui::Spacing();
        ImGui::SetWindowFontScale(1.35f);
        const char* heading = "PE ANALYZER // STATIC & HEURISTIC ENGINE";
        center_text(heading);
        ImGui::TextColored(ui_theme::AccentCyan, "%s", heading);
        ImGui::SetWindowFontScale(1.0f);
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        if (state.is_analyzing) {
            const char* analyzing_text = "[Выполняется глубокий анализ бинарника...]";
            center_text(analyzing_text);
            ImGui::TextColored(ui_theme::StatusWarn, "%s", analyzing_text);
            ImGui::Spacing();
            float progress = static_cast<float>(ImGui::GetTime() * 0.6f);
            progress = progress - static_cast<int>(progress);
            ImGui::ProgressBar(progress, ImVec2(-1.0f, 10.0f), "");
            ImGui::Spacing();
            const char* progress_text = "Парсинг PE-заголовков, расчет энтропии, дизассемблирование .text (Capstone)...";
            center_text(progress_text);
            ImGui::TextDisabled("%s", progress_text);
        }
        else {
            const char* instruction_lines[] = {
                "Перетащите исполняемый файл (.exe, .dll, .sys)",
                "или выберите его через проводник."
            };
            for (const char* line : instruction_lines) {
                center_text(line);
                ImGui::TextUnformatted(line);
            }
            ImGui::Spacing();

            ImGui::PushStyleColor(ImGuiCol_Button, ui_theme::AccentBlue);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ui_theme::AccentBlueHover);
            ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 1.0f, 1.0f));
            if (ImGui::Button("Выбрать PE-файл для анализа", ImVec2(-1.0f, 42.0f))) {
                std::string selected = OpenFileDialog(hwnd);
                if (!selected.empty()) {
                    strncpy_s(state.file_path, selected.c_str(), sizeof(state.file_path) - 1);
                    StartAnalysisTask(state);
                }
            }
            ImGui::PopStyleColor(3);

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            const float badge_spacing = ImGui::GetStyle().ItemSpacing.x;
            const auto badge_width = [](const char* label) {
                return ImGui::CalcTextSize(label).x + 16.0f;
            };
            const float first_row_width = badge_width("LIEF Parser") + badge_spacing + badge_width("Capstone x64");
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - first_row_width) * 0.5f);
            ui_theme::Badge("LIEF Parser", ui_theme::AccentBlue); ImGui::SameLine();
            ui_theme::Badge("Capstone x64", ui_theme::AccentCyan);

            ImGui::Spacing();
            const float second_row_width = badge_width("OLLVM & Syscall Detect") + badge_spacing + badge_width("Entropy & TLS");
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - second_row_width) * 0.5f);
            ui_theme::Badge("OLLVM & Syscall Detect", ui_theme::StatusWarn); ImGui::SameLine();
            ui_theme::Badge("Entropy & TLS", ui_theme::StatusSafe);
        }

        ImGui::EndChild();
        ImGui::PopStyleVar();
    }

    void RenderDashboardTab(const RawFileData& raw, const AnalysisResult& res) {
        const auto& asm_scan = res.ASM_SCAN;
        int packed_count = CountPackedSections(res);

        // --- 1. ПОЛОСА ОБЩЕГО УРОВНЯ УГРОЗЫ ---
        ImVec4 risk_col = (res.risk_score < 35) ? ui_theme::StatusSafe :
            (res.risk_score < 70) ? ui_theme::StatusWarn : ui_theme::StatusDanger;
        const char* verdict = (res.risk_score < 35) ? "НИЗКИЙ РИСК (ЧИСТО)" :
            (res.risk_score < 70) ? "СРЕДНИЙ РИСК (ПОДОЗРИТЕЛЬНО)" :
            "ВЫСОКИЙ РИСК (ВРЕДОНОСНОЕ ПО / ОБФУСКАЦИЯ)";

        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, risk_col);
        ImGui::ProgressBar(res.risk_score / 100.0f, ImVec2(-1.0f, 28.0f),
            std::format("ИНДЕКС УГРОЗЫ: {} / 100  —  {}", res.risk_score, verdict).c_str());
        ImGui::PopStyleColor();

        ImGui::Spacing();

        // --- 2. РЯД KPI-КАРТОЧЕК (ВКЛЮЧАЯ НОВЫЕ ПОЛЯ) ---
        float total_w = ImGui::GetContentRegionAvail().x;
        float spacing = ImGui::GetStyle().ItemSpacing.x;
        float card_w = (total_w - spacing * 3.0f) / 4.0f;

        // Карточка 1: OLLVM Обфускация (ollwm_obs)
        ui_theme::MetricCard(
            "CardOllvm",
            "OLLVM ОБФУСКАЦИЯ",
            asm_scan.ollwm_obs ? "ОБНАРУЖЕНА" : "НЕ НАЙДЕНА",
            asm_scan.ollwm_obs ? "Control Flow Flattening" : "Поток управления чист",
            asm_scan.ollwm_obs ? ui_theme::StatusDanger : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 2: Direct Syscalls (direct_syscall)
        ui_theme::MetricCard(
            "CardSyscall",
            "DIRECT SYSCALLS",
            std::format("{} шт.", asm_scan.direct_syscall),
            asm_scan.direct_syscall > 0 ? "SSN + mov r10 (обход EDR)" : "Прямых вызовов нет",
            asm_scan.direct_syscall > 0 ? ui_theme::StatusDanger : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 3: Упаковка (section_packed_info.packed)
        ui_theme::MetricCard(
            "CardPacked",
            "УПАКОВКА СЕКЦИЙ",
            packed_count > 0 ? std::format("ДА ({} секц.)", packed_count) : "НЕ УПАКОВАН",
            packed_count > 0 ? "Обнаружен криптор/пакер" : "Нормальная энтропия",
            packed_count > 0 ? ui_theme::StatusWarn : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 4: Дизассемблер и Anti-Debug
        bool asm_suspicious = asm_scan.anti_debug || asm_scan.rop_find;
        ui_theme::MetricCard(
            "CardAsm",
            "ANTI-DEBUG / ROP",
            asm_scan.anti_debug ? "ANTI-DEBUG!" : (asm_scan.rop_find ? "ROP-ЦЕПОЧКИ" : "ЧИСТО"),
            std::format("ROP: {} | RET: {}", asm_scan.rop_count, asm_scan.all_ret),
            asm_suspicious ? ui_theme::StatusWarn : ui_theme::StatusSafe,
            card_w
        );

        ImGui::Spacing();

        // --- 3. ДВЕ КОЛОНКИ: МЕТАДАННЫЕ PE И СРАБАТЫВАНИЯ ЭВРИСТИКИ ---
        float col_h = ImGui::GetContentRegionAvail().y;
        ImGui::BeginChild("LeftMetaCol", ImVec2(total_w * 0.38f, col_h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "МЕТАДАННЫЕ И ЗАГОЛОВКИ PE");
        ImGui::Separator();
        ImGui::Spacing();

        ImGui::Text("Всего секций: %d", raw.section_count);
        ImGui::Text("Entry Point:  0x%llX", raw.entry_point);
        ImGui::Text("Импортов:     %zu функций (%zu DLL)", raw.imported_functions.size(), raw.imported_dlls.size());

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        // Цифровая подпись
        ImGui::TextColored(ui_theme::TextMuted, "Цифровая подпись:");
        if (raw.sig_info.has_signature) {
            ui_theme::Badge(raw.sig_info.is_valid ? "ПОДПИСЬ ВАЛИДНА" : "ПОДПИСЬ ПОВРЕЖДЕНА",
                raw.sig_info.is_valid ? ui_theme::StatusSafe : ui_theme::StatusDanger);
            for (size_t i = 0; i < raw.sig_info.subject.size(); ++i) {
                ImGui::BulletText("Кому: %s", raw.sig_info.subject[i].c_str());
                if (i < raw.sig_info.issuer.size()) {
                    ImGui::TextDisabled("   Кем:  %s", raw.sig_info.issuer[i].c_str());
                }
            }
        }
        else {
            ui_theme::Badge("НЕТ ЦИФРОВОЙ ПОДПИСИ", ui_theme::StatusWarn);
        }

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        // TLS Callbacks
        ImGui::TextColored(ui_theme::TextMuted, "TLS Callbacks (Pre-Main):");
        if (raw.tls_info.cool_addr.empty()) {
            ImGui::TextDisabled("Отсутствуют");
        }
        else {
            ui_theme::Badge("АКТИВНЫ TLS CALLBACKS", ui_theme::StatusDanger);
            for (const auto& addr : raw.tls_info.cool_addr) {
                ImGui::BulletText("Callback VA: %s", addr.c_str());
            }
        }

        // Список упакованных секций из section_packed_info
        if (packed_count > 0 && !res.section_packed_info.sec_name.empty()) {
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::TextColored(ui_theme::StatusWarn, "Упакованные секции:");
            size_t lim = std::min(res.section_packed_info.sec_name.size(), res.section_packed_info.packed.size());
            for (size_t i = 0; i < lim; ++i) {
                if (res.section_packed_info.packed[i] > 0) {
                    ImGui::BulletText("%s (код упаковки: %d)",
                        res.section_packed_info.sec_name[i].c_str(),
                        res.section_packed_info.packed[i]);
                }
            }
        }

        ImGui::EndChild();
        ImGui::SameLine();

        // Правая колонка: Алерты эвристики и ассемблера
        ImGui::BeginChild("RightAlertsCol", ImVec2(0.0f, col_h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "ЖУРНАЛ ЭВРИСТИЧЕСКИХ СРАБАТЫВАНИЙ");
        ImGui::Separator();
        ImGui::Spacing();
        
        if (!res.yara_matches.empty()) {
            ImGui::TextColored(ui_theme::StatusDanger, "Сработавшие правила YARA (%zu):", res.yara_matches.size());
            ImGui::Spacing();

            if (ImGui::BeginTable("YaraMatchesTable", 2,
                ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Правило", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Вес риска", ImGuiTableColumnFlags_WidthFixed, 95.0f);
                ImGui::TableHeadersRow();

                for (const auto& m : res.yara_matches) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(ImVec4(1.0f, 0.55f, 0.55f, 1.0f), "%s", m.rule_name.c_str());

                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(ui_theme::StatusWarn, "+%d", m.weight);
                }
                ImGui::EndTable();
            }
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
        }
        else {
            ImGui::TextDisabled("Совпадений с правилами YARA не найдено.");
            ImGui::Spacing();
        }

        if (res.alerts.empty() && asm_scan.asm_alert.empty() && res.chains.empty()) {
            ImGui::TextColored(ui_theme::StatusSafe, "[+] Подозрительных паттернов и угроз не выявлено.");
        }
        else {
            if (!res.chains.empty()) {
                ImGui::TextColored(ui_theme::StatusDanger, "Поведенческие цепочки:");
                for (size_t i = 0; i < res.chains.size(); ++i) {
                    const auto& chain = res.chains[i];
                    ImGui::TextColored(ui_theme::StatusDanger, "  [CHAIN] %s", chain.c_str());
                    RenderFindingExplanation(chain, static_cast<int>(i));
                }
                ImGui::Spacing();
            }

            if (!res.alerts.empty()) {
                ImGui::TextColored(ui_theme::TextMuted, "Статический анализ и API (%zu):", res.alerts.size());
                for (size_t i = 0; i < res.alerts.size(); ++i) {
                    const auto& alert = res.alerts[i];
                    ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.45f, 1.0f), "  [!] %s", alert.c_str());
                    RenderFindingExplanation(alert, static_cast<int>(i));
                }
                ImGui::Spacing();
            }

            if (!asm_scan.asm_alert.empty()) {
                ImGui::TextColored(ui_theme::TextMuted, "Анализ машинного кода (.text) (%zu):", asm_scan.asm_alert.size());
                for (size_t i = 0; i < asm_scan.asm_alert.size(); ++i) {
                    const auto& warn = asm_scan.asm_alert[i];
                    ImGui::TextColored(ui_theme::StatusWarn, "  [ASM] %.*s", static_cast<int>(warn.size()), warn.data());
                    RenderFindingExplanation(warn, static_cast<int>(res.alerts.size() + i));
                }
            }
        }

        ImGui::EndChild();
    }

    void RenderSectionsTab(const RawFileData& raw, const AnalysisResult& res, AppState& state) {
        size_t count = std::min(raw.section_names.size(), raw.sections_entropy.size());
        float table_h = ImGui::GetContentRegionAvail().y - 135.0f;
        if (ImGui::BeginTable("SectionsTable", 6,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, table_h))) {

            ImGui::TableSetupColumn("Секция", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableSetupColumn("Статус упаковки", ImGuiTableColumnFlags_WidthFixed, 130.0f);
            ImGui::TableSetupColumn("Virtual Addr", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableSetupColumn("Raw Size", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableSetupColumn("Characteristics", ImGuiTableColumnFlags_WidthFixed, 120.0f);
            ImGui::TableSetupColumn("Энтропия (0.0 - 8.0)", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < count; ++i) {
                ImGui::TableNextRow();
                bool is_selected = (state.selected_section == static_cast<int>(i));
                bool packed = IsSectionPacked(raw, res, i);

                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(raw.section_names[i].c_str(), is_selected, ImGuiSelectableFlags_SpanAllColumns)) {
                    state.selected_section = static_cast<int>(i);
                }

                ImGui::TableSetColumnIndex(1);
                if (packed) {
                    ui_theme::Badge("PACKED", ui_theme::StatusDanger);
                }
                else {
                    ui_theme::Badge("NORMAL", ui_theme::StatusSafe);
                }

                ImGui::TableSetColumnIndex(2);
                ImGui::Text("0x%llX", raw.section_virtual_add[i]);

                ImGui::TableSetColumnIndex(3);
                ImGui::Text("%llu B", raw.section_raw_size[i]);

                ImGui::TableSetColumnIndex(4);
                ImGui::Text("0x%X", raw.section_character[i]);

                ImGui::TableSetColumnIndex(5);
                double ent = raw.sections_entropy[i].comparison.entropy_all;
                ImVec4 e_col = (ent > 7.0) ? ui_theme::StatusDanger :
                    (ent > 6.2) ? ui_theme::StatusWarn : ui_theme::StatusSafe;
                const float value_width = ImGui::CalcTextSize("8.00").x;
                const float value_spacing = ImGui::GetStyle().ItemInnerSpacing.x;
                const float bar_width = std::max(1.0f,
                    ImGui::GetContentRegionAvail().x - value_width - value_spacing);
                ImGui::PushStyleColor(ImGuiCol_PlotHistogram, e_col);
                ImGui::ProgressBar(static_cast<float>(ent / 8.0), ImVec2(bar_width, ImGui::GetTextLineHeight()), "");
                ImGui::PopStyleColor();
                ImGui::SameLine(0.0f, value_spacing);
                ImGui::Text("%.2f", ent);
            }
            ImGui::EndTable();
        }

        // Нижняя карточка деталей выбранной секции
        if (state.selected_section >= 0 && static_cast<size_t>(state.selected_section) < count) {
            const auto& sec_ent = raw.sections_entropy[state.selected_section];
            const auto& comp = sec_ent.comparison;

            ImGui::BeginChild("SectionDetailsBox", ImVec2(0.0f, 0.0f), true);
            ImGui::TextColored(ui_theme::AccentCyan, "Детальный профиль энтропии секции [ %s ]:", sec_ent.section_name.c_str());
            ImGui::Separator();
            ImGui::Text("Общая: %.3f   |   Без 0x00 (NULL): %.3f   |   Без 0x90 (NOP): %.3f   |   Без 0xCC (INT3): %.3f",
                comp.entropy_all, comp.entropy_no_null, comp.entropy_no_nop, comp.entropy_no_int3);

            if (!sec_ent.found_signatures.empty()) {
                for (const auto& sig : sec_ent.found_signatures) {
                    if (sig.found) {
                        ImGui::TextColored(ui_theme::StatusWarn,
                            "[!] Внутри секции обнаружена вложенная сигнатура (Type ID: %d) на смещении 0x%zX",
                            static_cast<int>(sig.type), sig.offset);
                    }
                }
            }
            else {
                ImGui::TextDisabled("Вложенных файловых сигнатур внутри секции не обнаружено.");
            }
            ImGui::EndChild();
        }
    }

    void RenderImportsTab(const RawFileData& raw, AppState& state) {
        state.import_filter.Draw("Фильтр API...", 280.0f);
        ImGui::SameLine();
        ImGui::Checkbox("Только подозрительные функции", &state.only_suspicious_imports);

        ImGui::Spacing();
        float h = ImGui::GetContentRegionAvail().y;

        // Левая панель: DLL
        ImGui::BeginChild("DllPanel", ImVec2(280.0f, h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "БИБЛИОТЕКИ (%zu)", raw.imported_dlls.size());
        ImGui::Separator();
        for (const auto& dll : raw.imported_dlls) {
            ImGui::BulletText("%s", dll.c_str());
        }
        ImGui::EndChild();

        ImGui::SameLine();

        // Правая панель: Функции
        ImGui::BeginChild("FuncPanel", ImVec2(0.0f, h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "ИМПОРТИРУЕМЫЕ ФУНКЦИИ (%zu)", raw.imported_functions.size());
        ImGui::Separator();

        for (const auto& func : raw.imported_functions) {
            bool susp = IsSuspiciousApi(func);
            if (state.only_suspicious_imports && !susp) continue;
            if (!state.import_filter.PassFilter(func.c_str())) continue;

            if (susp) {
                ImGui::TextColored(ui_theme::StatusDanger, "[SUSPECT] %s", func.c_str());
            }
            else {
                ImGui::TextUnformatted(func.c_str());
            }
        }
        ImGui::EndChild();
    }

    void RenderStringsTab(const RawFileData& raw, AppState& state) {
        ImGui::TextColored(ui_theme::AccentCyan, "ИЗВЛЕЧЕННЫЕ СТРОКИ: %zu", raw.raw_strings.size());
        ImGui::TextDisabled("Печатные ASCII-строки из .rdata длиной от 4 символов; это не полный список Unicode-строк файла.");
        state.strings_filter.Draw("Фильтр строк...", 300.0f);

        const size_t visible_count = static_cast<size_t>(std::count_if(
            raw.raw_strings.begin(), raw.raw_strings.end(),
            [&state](const std::string& value) { return state.strings_filter.PassFilter(value.c_str()); }));

        if (raw.raw_strings.empty()) {
            ImGui::TextDisabled("В секции .rdata не найдено печатных строк длиной от 4 символов.");
            return;
        }
        if (visible_count == 0) {
            ImGui::TextDisabled("По этому фильтру строки не найдены.");
            return;
        }

        ImGui::TextDisabled("Показано строк: %zu из %zu", visible_count, raw.raw_strings.size());
        const float table_height = ImGui::GetContentRegionAvail().y;
        if (ImGui::BeginTable("RawStringsTable", 2,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, table_height))) {
            ImGui::TableSetupColumn("№", ImGuiTableColumnFlags_WidthFixed, 55.0f);
            ImGui::TableSetupColumn("Строка", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < raw.raw_strings.size(); ++i) {
                const std::string& value = raw.raw_strings[i];
                if (!state.strings_filter.PassFilter(value.c_str())) {
                    continue;
                }

                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::Text("%zu", i + 1);
                ImGui::TableSetColumnIndex(1);
                ImGui::TextWrapped("%s", value.c_str());
            }
            ImGui::EndTable();
        }
    }

    void RenderKnowledgeTab(AppState& state) {
        struct KnowledgeEntry {
            const char* term;
            const char* explanation;
        };
        static constexpr KnowledgeEntry entries[] = {
            { "Статический анализ", "Изучение структуры и содержимого файла без его запуска. Такой анализ быстрее и безопаснее, но часть поведения может быть скрыта или проявиться только при выполнении." },
            { "PE и секции", "PE — формат исполняемых файлов Windows. Секции разделяют содержимое: например, .text обычно содержит код, а .rdata — константы и читаемые строки." },
            { "Строки и индикаторы", "Читаемые строки (например, URL, имена ключей реестра или команды) могут подсказать назначение файла. Строка может быть неиспользуемой или относиться к обычному ПО, поэтому сама по себе она не доказывает угрозу." },
            { "Связь строк и импортов", "Анализатор сопоставляет группы импортируемых функций с подходящими строками. Совпадение нескольких независимых признаков повышает подозрительность, но остаётся эвристикой и может ошибаться." },
            { "Импорты", "Импорт — функция из системной или сторонней библиотеки, которую файл может вызывать. Например, сетевые или межпроцессные функции дают подсказки о возможностях программы, но не подтверждают, что она ими воспользуется." },
            { "ROP-гаджеты и цепочки", "ROP использует короткие фрагменты машинного кода, часто заканчивающиеся инструкцией RET, чтобы последовательно выполнять их без обычного вызова функций. Счётчик найденных фрагментов — лишь приблизительная эвристика; он не доказывает наличие работающей ROP-цепочки или эксплуатации." },
            { "RET", "Инструкция возврата из функции. Она встречается в обычных программах; большое число RET или найденных рядом фрагментов само по себе не означает атаку." },
            { "OLLVM и flattening", "Обфускация изменяет структуру кода, чтобы затруднить чтение. Control-flow flattening заменяет обычные переходы диспетчером состояний. Обфускацию используют как вредоносные, так и легитимные программы." },
            { "Direct syscall", "Вызов системной службы Windows напрямую, минуя часть обычных пользовательских API. Это может услложнить перехват вызова, но прямые системные вызовы встречаются и в специализированном легитимном ПО." },
            { "Энтропия", "Мера непредсказуемости байтов в секции (обычно от 0 до 8). Высокое значение может указывать на сжатие, шифрование или упаковку, но также бывает у обычных ресурсов и данных." },
            { "Упаковка", "Упаковщик сжимает или преобразует содержимое и восстанавливает его при запуске. Это может скрывать код, но также используется для защиты и уменьшения размера программ." },
            { "Anti-debug", "Проверки, пытающиеся обнаружить отладчик. Они бывают у вредоносного ПО, защитных оболочек и диагностических инструментов; результат проверки нужно рассматривать вместе с другими признаками." },
            { "TLS callback", "Функция PE-файла, которую Windows может вызвать до основной точки входа. Это штатный механизм инициализации, но необычные callbacks иногда используют для раннего скрытого выполнения." },
            { "Правила YARA", "Правила ищут в файле заданные сочетания байтов, строк или других признаков. Совпадение означает соответствие правилу, а не гарантированное заражение." },
            { "Индекс риска", "Сумма весов обнаруженных эвристик, ограниченная шкалой программы. Это не вероятность заражения и не вердикт антивируса; изучайте конкретные признаки и проверяйте файл другими средствами." }
        };

        ImGui::TextWrapped("Краткие пояснения к показателям анализатора. Любой отдельный признак может встречаться в безопасном файле.");
        state.knowledge_filter.Draw("Поиск по справке...", 300.0f);
        ImGui::Spacing();

        const float table_height = ImGui::GetContentRegionAvail().y;
        if (ImGui::BeginTable("KnowledgeBaseTable", 2,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, table_height))) {
            ImGui::TableSetupColumn("Термин", ImGuiTableColumnFlags_WidthFixed, 210.0f);
            ImGui::TableSetupColumn("Что это значит", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();

            for (const KnowledgeEntry& entry : entries) {
                const std::string searchable = std::string(entry.term) + " " + entry.explanation;
                if (!state.knowledge_filter.PassFilter(searchable.c_str())) {
                    continue;
                }

                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextColored(ui_theme::AccentCyan, "%s", entry.term);
                ImGui::TableSetColumnIndex(1);
                ImGui::TextWrapped("%s", entry.explanation);
            }
            ImGui::EndTable();
        }
    }

} // namespace

void StartAnalysisTask(AppState& state) {
    if (state.is_analyzing || strlen(state.file_path) == 0) return;

    state.is_analyzing = true;
    state.has_data = false;
    state.error_msg.clear();
    state.selected_section = 0;
    state.status_msg = "Идет парсинг заголовков и дизассемблирование...";
    std::string target = state.file_path;

    state.worker = std::async(std::launch::async, [target]() {
        AnalysisTaskResult result;
        try {
            result.raw_data = parser::parse_binary(target);
            if (!result.raw_data.is_pe) {
                result.error = "Не удалось открыть файл как PE: " + target;
                return result;
            }
            result.analysis_result = analyzer::analyze(result.raw_data);
        }
        catch (const std::exception& error) {
            result.error = "Ошибка анализа: " + std::string(error.what());
        }
        catch (...) {
            result.error = "Ошибка анализа: возникла неизвестная ошибка.";
        }
        return result;
    });
}
void RenderAnalyzerUI(HWND hwnd, AppState& state) {
    // Проверка завершения фонового потока
    if (state.is_analyzing && state.worker.valid()) {
        if (state.worker.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
            state.is_analyzing = false;
            try {
                AnalysisTaskResult result = state.worker.get();
                state.error_msg = std::move(result.error);
                if (state.error_msg.empty()) {
                    state.raw_data = std::move(result.raw_data);
                    state.analysis_result = std::move(result.analysis_result);
                    state.has_data = true;
                    state.status_msg = "Анализ успешно завершен.";
                }
                else {
                    state.has_data = false;
                    state.status_msg = "Не удалось выполнить анализ.";
                }
            }
            catch (const std::exception& error) {
                state.error_msg = "Ошибка анализа: " + std::string(error.what());
                state.has_data = false;
                state.status_msg = "Не удалось выполнить анализ.";
            }
            catch (...) {
                state.error_msg = "Ошибка анализа: возникла неизвестная ошибка.";
                state.has_data = false;
                state.status_msg = "Не удалось выполнить анализ.";
            }
        }
    }

    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings;

    ImGui::Begin("PE Analyzer Root", nullptr, flags);

    // --- ВЕРХНИЙ ТУЛБАР ---
    const float available_width = ImGui::GetContentRegionAvail().x;
    const float button_spacing = ImGui::GetStyle().ItemSpacing.x;
    const float frame_padding = ImGui::GetStyle().FramePadding.x;
    const auto button_width = [frame_padding](const char* label) {
        return ImGui::CalcTextSize(label).x + frame_padding * 2.0f;
    };
    const float browse_width = button_width("Обзор...");
    const float analyze_width = button_width("Анализировать");
    const float report_width = button_width("Сохранить отчет");
    const float theme_width = 150.0f;
    const float buttons_width = browse_width + analyze_width + report_width + theme_width + button_spacing * 3.0f;
    ImGui::SetNextItemWidth(std::max(0.0f, available_width - buttons_width));
    ImGui::InputTextWithHint("##filepath", "Путь к PE-файлу (.exe / .dll / .sys)...", state.file_path, IM_ARRAYSIZE(state.file_path));
    ImGui::SameLine();

    if (ImGui::Button("Обзор...", ImVec2(browse_width, 0))) {
        std::string selected = OpenFileDialog(hwnd);
        if (!selected.empty()) {
            strncpy_s(state.file_path, selected.c_str(), sizeof(state.file_path) - 1);
            StartAnalysisTask(state);
        }
    }
    ImGui::SameLine();

    ImGui::BeginDisabled(state.is_analyzing || strlen(state.file_path) == 0);
    ImGui::PushStyleColor(ImGuiCol_Button, ui_theme::AccentBlue);
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 1.0f, 1.0f));
    if (ImGui::Button("Анализировать", ImVec2(analyze_width, 0))) {
        StartAnalysisTask(state);
    }
    ImGui::PopStyleColor(2);
    ImGui::EndDisabled();
    ImGui::SameLine();

    ImGui::BeginDisabled(!state.has_data);
    if (ImGui::Button("Сохранить отчет", ImVec2(report_width, 0))) {
        std::string out = std::string(state.file_path) + "_report.txt";
        if (save_result::save_report_to_file(out, state.raw_data, state.analysis_result)) {
            state.status_msg = "Отчет сохранен: " + out;
        }
        else {
            state.status_msg = "Ошибка записи файла отчета!";
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (DrawThemeToggleButton(state.light_theme)) {
        state.light_theme = !state.light_theme;
        ui_theme::ApplyThemeColors(state.light_theme);
    }
    if (state.error_msg.empty()) {
        ImGui::TextDisabled("Статус: %s", state.status_msg.c_str());
    }
    else {
        ImGui::TextColored(ui_theme::StatusDanger, "%s", state.error_msg.c_str());
    }
    ImGui::Spacing();

    // --- КОНТЕНТ ---
    if (!state.has_data) {
        RenderWelcomeScreen(hwnd, state);
    }
    else {
        if (ImGui::BeginTabBar("MainWorkspaceTabs")) {
            if (ImGui::BeginTabItem("  Обзор и Угрозы  ")) {
                ImGui::Spacing();
                RenderDashboardTab(state.raw_data, state.analysis_result);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Секции и Энтропия  ")) {
                ImGui::Spacing();
                RenderSectionsTab(state.raw_data, state.analysis_result, state);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Таблица Импортов  ")) {
                ImGui::Spacing();
                RenderImportsTab(state.raw_data, state);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Строки файла  ")) {
                ImGui::Spacing();
                RenderStringsTab(state.raw_data, state);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Справка  ")) {
                ImGui::Spacing();
                RenderKnowledgeTab(state);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Термины  ")) {
                ImGui::Spacing();
                RenderGlossaryTab(state);
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }
    }

    ImGui::End();
}
