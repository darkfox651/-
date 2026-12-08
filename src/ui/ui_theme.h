#pragma once
#include "imgui.h"
#include <string>

namespace ui_theme {
    inline ImVec4 BgMain = ImVec4(0.067f, 0.075f, 0.094f, 1.00f);
    inline ImVec4 BgCard = ImVec4(0.098f, 0.110f, 0.137f, 1.00f);
    inline ImVec4 BgCardHover = ImVec4(0.125f, 0.141f, 0.176f, 1.00f);
    inline ImVec4 BorderSubtle = ImVec4(0.176f, 0.200f, 0.251f, 1.00f);
    inline ImVec4 AccentBlue = ImVec4(0.231f, 0.510f, 0.965f, 1.00f);
    inline ImVec4 AccentBlueHover = ImVec4(0.30f, 0.58f, 0.98f, 1.00f);
    inline ImVec4 AccentCyan = ImVec4(0.024f, 0.714f, 0.831f, 1.00f);
    inline ImVec4 StatusSafe = ImVec4(0.063f, 0.725f, 0.506f, 1.00f);
    inline ImVec4 StatusWarn = ImVec4(0.961f, 0.620f, 0.043f, 1.00f);
    inline ImVec4 StatusDanger = ImVec4(0.937f, 0.267f, 0.267f, 1.00f);
    inline ImVec4 TextMuted = ImVec4(0.580f, 0.639f, 0.722f, 1.00f);

    inline void ApplyThemeColors(bool light) {
        if (light) {
            BgMain = ImVec4(0.95f, 0.96f, 0.98f, 1.00f);
            BgCard = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
            BgCardHover = ImVec4(0.96f, 0.91f, 0.86f, 1.00f);
            BorderSubtle = ImVec4(0.82f, 0.77f, 0.70f, 1.00f);
            AccentBlue = ImVec4(0.72f, 0.29f, 0.05f, 1.00f);
            AccentBlueHover = ImVec4(0.60f, 0.22f, 0.03f, 1.00f);
            AccentCyan = ImVec4(0.00f, 0.43f, 0.52f, 1.00f);
            StatusSafe = ImVec4(0.02f, 0.45f, 0.32f, 1.00f);
            StatusWarn = ImVec4(0.64f, 0.36f, 0.00f, 1.00f);
            StatusDanger = ImVec4(0.72f, 0.12f, 0.12f, 1.00f);
            TextMuted = ImVec4(0.22f, 0.25f, 0.30f, 1.00f);
        }
        else {
            BgMain = ImVec4(0.067f, 0.075f, 0.094f, 1.00f);
            BgCard = ImVec4(0.098f, 0.110f, 0.137f, 1.00f);
            BgCardHover = ImVec4(0.125f, 0.141f, 0.176f, 1.00f);
            BorderSubtle = ImVec4(0.176f, 0.200f, 0.251f, 1.00f);
            AccentBlue = ImVec4(0.231f, 0.510f, 0.965f, 1.00f);
            AccentBlueHover = ImVec4(0.30f, 0.58f, 0.98f, 1.00f);
            AccentCyan = ImVec4(0.024f, 0.714f, 0.831f, 1.00f);
            StatusSafe = ImVec4(0.063f, 0.725f, 0.506f, 1.00f);
            StatusWarn = ImVec4(0.961f, 0.620f, 0.043f, 1.00f);
            StatusDanger = ImVec4(0.937f, 0.267f, 0.267f, 1.00f);
            TextMuted = ImVec4(0.580f, 0.639f, 0.722f, 1.00f);
        }

        ImGuiStyle& style = ImGui::GetStyle();
        ImVec4* c = style.Colors;
        c[ImGuiCol_Text] = light ? ImVec4(0.035f, 0.04f, 0.055f, 1.00f) : ImVec4(0.94f, 0.96f, 0.98f, 1.00f);
        c[ImGuiCol_TextDisabled] = TextMuted;
        c[ImGuiCol_WindowBg] = BgMain;
        c[ImGuiCol_ChildBg] = BgCard;
        c[ImGuiCol_PopupBg] = BgCard;
        c[ImGuiCol_Border] = BorderSubtle;
        c[ImGuiCol_NavHighlight] = BorderSubtle;
        c[ImGuiCol_FrameBg] = light ? ImVec4(0.90f, 0.91f, 0.93f, 1.00f) : ImVec4(0.12f, 0.14f, 0.18f, 1.00f);
        c[ImGuiCol_FrameBgHovered] = light ? ImVec4(0.86f, 0.87f, 0.90f, 1.00f) : ImVec4(0.16f, 0.19f, 0.24f, 1.00f);
        c[ImGuiCol_FrameBgActive] = light ? ImVec4(0.96f, 0.83f, 0.72f, 1.00f) : ImVec4(0.20f, 0.23f, 0.30f, 1.00f);
        c[ImGuiCol_Button] = light ? ImVec4(0.88f, 0.89f, 0.91f, 1.00f) : ImVec4(0.16f, 0.19f, 0.25f, 1.00f);
        c[ImGuiCol_ButtonHovered] = light ? ImVec4(0.98f, 0.83f, 0.70f, 1.00f) : ImVec4(0.22f, 0.26f, 0.34f, 1.00f);
        c[ImGuiCol_ButtonActive] = light ? AccentBlueHover : AccentBlue;
        c[ImGuiCol_Header] = ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, light ? 0.14f : 0.22f);
        c[ImGuiCol_HeaderHovered] = ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, light ? 0.24f : 0.35f);
        c[ImGuiCol_HeaderActive] = ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, light ? 0.34f : 0.50f);
        c[ImGuiCol_Tab] = light ? ImVec4(0.90f, 0.91f, 0.93f, 1.00f) : ImVec4(0.11f, 0.13f, 0.16f, 1.00f);
        c[ImGuiCol_TabHovered] = ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, light ? 0.22f : 0.40f);
        c[ImGuiCol_TabSelected] = light ? ImVec4(0.99f, 0.90f, 0.83f, 1.00f) : AccentBlue;
        c[ImGuiCol_TabSelectedOverline] = AccentBlue;
        c[ImGuiCol_TabDimmedSelected] = light ? ImVec4(0.99f, 0.90f, 0.83f, 0.72f) : ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, 0.72f);
        c[ImGuiCol_TabDimmedSelectedOverline] = ImVec4(AccentBlue.x, AccentBlue.y, AccentBlue.z, 0.72f);
        c[ImGuiCol_TableHeaderBg] = light ? ImVec4(0.90f, 0.91f, 0.93f, 1.00f) : ImVec4(0.13f, 0.15f, 0.19f, 1.00f);
        c[ImGuiCol_TableBorderStrong] = BorderSubtle;
        c[ImGuiCol_TableBorderLight] = light ? ImVec4(0.86f, 0.83f, 0.78f, 1.00f) : ImVec4(0.14f, 0.16f, 0.20f, 1.00f);
        c[ImGuiCol_TableRowBg] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
        c[ImGuiCol_TableRowBgAlt] = light ? ImVec4(0.0f, 0.0f, 0.0f, 0.035f) : ImVec4(1.0f, 1.0f, 1.0f, 0.02f);
        c[ImGuiCol_Separator] = BorderSubtle;
    }

    inline void ApplyModernTheme() {
        ImGuiStyle& style = ImGui::GetStyle();
        style.WindowPadding = ImVec2(16.0f, 16.0f);
        style.FramePadding = ImVec2(12.0f, 7.0f);
        style.CellPadding = ImVec2(10.0f, 8.0f);
        style.ItemSpacing = ImVec2(10.0f, 10.0f);
        style.ItemInnerSpacing = ImVec2(8.0f, 6.0f);
        style.ButtonTextAlign = ImVec2(0.5f, 0.5f);
        style.ScrollbarSize = 12.0f;
        style.WindowRounding = 8.0f;
        style.ChildRounding = 8.0f;
        style.FrameRounding = 6.0f;
        style.PopupRounding = 6.0f;
        style.ScrollbarRounding = 6.0f;
        style.GrabRounding = 6.0f;
        style.TabRounding = 6.0f;
        style.WindowBorderSize = 0.0f;
        style.ChildBorderSize = 1.0f;
        style.FrameBorderSize = 1.0f;
        style.TabBorderSize = 0.0f;
        ApplyThemeColors(false);
    }

    inline void Badge(const char* label, const ImVec4& color) {
        const ImVec4 bg(color.x, color.y, color.z, 0.16f);
        ImGui::PushStyleColor(ImGuiCol_Button, bg);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, bg);
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, bg);
        ImGui::PushStyleColor(ImGuiCol_Text, color);
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(color.x, color.y, color.z, 0.45f));
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8.0f, 3.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 4.0f);
        ImGui::SmallButton(label);
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(5);
    }

    inline void MetricCard(const char* id, const char* title, const std::string& value,
        const std::string& subtitle, const ImVec4& accent, float width) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, BgCard);
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(accent.x, accent.y, accent.z, 0.35f));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f, 8.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(10.0f, 4.0f));
        ImGui::BeginChild(id, ImVec2(width, 92.0f), true,
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

        const float title_height = ImGui::GetTextLineHeight();
        ImGui::SetWindowFontScale(1.2f);
        const float value_height = ImGui::GetTextLineHeight();
        ImGui::SetWindowFontScale(1.0f);
        const float subtitle_height = ImGui::GetTextLineHeight();
        const float spacing = ImGui::GetStyle().ItemSpacing.y;
        const float content_height = title_height + value_height + subtitle_height + spacing * 2.0f;
        const float available_height = ImGui::GetContentRegionAvail().y;
        ImGui::SetCursorPosY(ImGui::GetCursorPosY() + (available_height - content_height) * 0.5f);

        const auto center_text = [](const char* text) {
            const float text_width = ImGui::CalcTextSize(text).x;
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - text_width) * 0.5f);
        };
        center_text(title);
        ImGui::TextColored(TextMuted, "%s", title);
        ImGui::SetWindowFontScale(1.2f);
        center_text(value.c_str());
        ImGui::TextColored(accent, "%s", value.c_str());
        ImGui::SetWindowFontScale(1.0f);
        center_text(subtitle.c_str());
        ImGui::TextDisabled("%s", subtitle.c_str());

        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(2);
    }
}
