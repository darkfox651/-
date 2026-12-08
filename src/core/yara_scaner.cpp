#include"yara_scanner.h"
#include <algorithm>
#include <yara.h>
#include <cstring>
#include <Windows.h>
namespace {
    struct MemStreamContext {
        const uint8_t* data = nullptr;
        std::size_t size = 0;
        std::size_t offset = 0;
    };

    size_t mem_stream_read(void* ptr, size_t size, size_t count, void* user_data) {
        auto* ctx = static_cast<MemStreamContext*>(user_data);
        if (!ctx || !ctx->data || ctx->offset >= ctx->size || size == 0 || count == 0) {
            return 0;
        }

        const std::size_t bytes_requested = size * count;
        const std::size_t bytes_available = ctx->size - ctx->offset;
        const std::size_t bytes_to_copy = std::min(bytes_requested, bytes_available);

        std::memcpy(ptr, ctx->data + ctx->offset, bytes_to_copy);
        ctx->offset += bytes_to_copy;

        return bytes_to_copy / size;
    }
    int extract_rule_weight(YR_RULE* rule) {
        int score = 60; // значение по умолчанию, если в meta нет score

        YR_META* meta = nullptr;
        yr_rule_metas_foreach(rule, meta) {
            if (meta && meta->identifier && std::string_view(meta->identifier) == "score") {
                if (meta->type == META_TYPE_INTEGER) {
                    score = static_cast<int>(meta->integer);
                }
                break;
            }
        }

        int weight = score / 3;
        return std::max(1, weight);
    }

    int yara_scan_callback(YR_SCAN_CONTEXT* /*context*/, int message, void* message_data, void* user_data) {
        if (message == CALLBACK_MSG_RULE_MATCHING && message_data != nullptr && user_data != nullptr) {
            auto* rule = static_cast<YR_RULE*>(message_data);
            auto* matches = static_cast<std::vector<AnalysisResult::YaraMatch>*>(user_data);

            AnalysisResult::YaraMatch match;
            match.rule_name = (rule->identifier != nullptr) ? rule->identifier : "unknown_rule";
            match.weight = extract_rule_weight(rule);

            matches->push_back(std::move(match));
        }

        return CALLBACK_CONTINUE;
    }

} // namespace
bool YaraScanner::load_from_resource(int resource_id) {
    HMODULE module = GetModuleHandleW(nullptr);
    // Тип ресурса на скрине — строковый "RC_DATA"
    HRSRC res_info = FindResourceW(module, MAKEINTRESOURCEW(resource_id), L"RC_DATA");
    if (!res_info) {
        return false;
    }

    const DWORD res_size = SizeofResource(module, res_info);
    HGLOBAL res_handle = LoadResource(module, res_info);
    if (!res_handle || res_size == 0) {
        return false;
    }

    const void* res_ptr = LockResource(res_handle);
    if (!res_ptr) {
        return false;
    }

        MemStreamContext ctx{
        static_cast<const uint8_t*>(res_ptr),
        static_cast<std::size_t>(res_size),
        0
    };

    YR_STREAM stream{};
    stream.user_data = &ctx;
    stream.read = mem_stream_read;

    const int status = yr_rules_load_stream(&stream, &rules_);
    if (status != ERROR_SUCCESS) {
        rules_ = nullptr;
        return false;
    }

    last_error_.clear();
    return true;
}
YaraScanner::YaraScanner() {
    if (yr_initialize() == ERROR_SUCCESS) {
        initialized_ = true;
    }
    else {
        last_error_ = "Failed to initialize libyara";
    }
}

YaraScanner::~YaraScanner() {
    if (rules_ != nullptr) {
        yr_rules_destroy(rules_);
        rules_ = nullptr;
    }
    if (initialized_) {
        yr_finalize();
        initialized_ = false;
    }
}

bool YaraScanner::load_compiled_rules(const std::string& rules_path) {
    if (!initialized_) {
        last_error_ = "libyara is not initialized";
        return false;
    }

    if (rules_ != nullptr) {
        yr_rules_destroy(rules_);
        rules_ = nullptr;
    }

    const int status = yr_rules_load(rules_path.c_str(), &rules_);
    if (status != ERROR_SUCCESS) {
        rules_ = nullptr;
        last_error_ = "Failed to load compiled YARA rules (" + rules_path + "), code: " + std::to_string(status);
        return false;
    }

    last_error_.clear();
    return true;
}

bool YaraScanner::scan_buffer(const uint8_t* data, std::size_t size, AnalysisResult& out_result) const {
    out_result.yara_matches.clear();

    if (!initialized_ || rules_ == nullptr) {
        last_error_ = "YARA rules are not loaded";
        return false;
    }

    if (data == nullptr || size == 0) {
        last_error_ = "Empty input buffer for YARA scan";
        return false;
    }

    const int status = yr_rules_scan_mem(
        rules_,
        data,
        size,
        0,
        yara_scan_callback,
        &out_result.yara_matches,
        0
    );

    if (status != ERROR_SUCCESS) {
        last_error_ = "YARA scan failed with code: " + std::to_string(status);
        return false;
    }

    for (const auto& m : out_result.yara_matches) {
        out_result.risk_score += m.weight;
        out_result.alerts.push_back("[YARA] " + m.rule_name + " (+" + std::to_string(m.weight) + ")");
    }

    last_error_.clear();
    return true;
}
