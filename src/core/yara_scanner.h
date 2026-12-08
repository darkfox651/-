#include"types.h"
#pragma once
#include"../ui/resource.h"
#include <cstdint>
#include <string>
#include <vector>
struct YR_RULES;
class YaraScanner {
public:
    YaraScanner();
    ~YaraScanner();

bool load_from_resource(int resource_id = IDR_RC_DATA1);
    YaraScanner(const YaraScanner&) = delete;
    YaraScanner& operator=(const YaraScanner&) = delete;
    bool load_compiled_rules(const std::string& rules_path);
    bool scan_buffer(const uint8_t* data, std::size_t size, AnalysisResult& out_result) const;

    bool is_ready() const noexcept { return rules_ != nullptr; }
    const std::string& last_error() const noexcept { return last_error_; }

    private:
    YR_RULES* rules_ = nullptr;
    bool initialized_ = false;
    mutable std::string last_error_;
};