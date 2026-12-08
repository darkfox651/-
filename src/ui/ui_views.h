#pragma once
#include <windows.h>
#include <string>
#include <future>
#include <utility>
#include "imgui.h"
#include "../core/types.h"
struct AnalysisTaskResult {
    RawFileData raw_data;
    AnalysisResult analysis_result;
    std::string error;
};

struct AppState {
    char file_path[512] = "";
    bool is_analyzing = false;
    bool has_data = false;
    bool only_suspicious_imports = false;
    bool light_theme = false;
    int selected_section = 0;

    std::string status_msg = "Готов к работе. Перетащите PE-файл в окно или выберите вручную.";
    RawFileData raw_data;
    AnalysisResult analysis_result;
    std::string error_msg;
    std::future<AnalysisTaskResult> worker;
    ImGuiTextFilter import_filter;
    ImGuiTextFilter strings_filter;
    ImGuiTextFilter knowledge_filter;
    ImGuiTextFilter glossary_filter;
};

void StartAnalysisTask(AppState& state);
void RenderAnalyzerUI(HWND hwnd, AppState& state);
