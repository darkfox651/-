#include "save.h"
#include <algorithm>
#include <fstream>
#include <iomanip>

namespace {
    const char* EntropyFindingName(EntropyFinding type) {
        switch (type) {
        case EntropyFinding::PackedCode: return "Packed code";
        case EntropyFinding::EncryptedPayload: return "Encrypted payload";
        case EntropyFinding::ImagePng: return "PNG image";
        case EntropyFinding::ImageJpg: return "JPEG image";
        case EntropyFinding::CompressedZlib: return "Compressed data";
        case EntropyFinding::NullPadding: return "Null padding";
        case EntropyFinding::Anomaly: return "Anomaly";
        default: return "Unknown";
        }
    }

    bool IsSectionPacked(const RawFileData& raw_data, const AnalysisResult& result, size_t index) {
        const auto& packed_info = result.section_packed_info;
        const size_t count = std::min(packed_info.sec_name.size(), packed_info.packed.size());
        for (size_t i = 0; i < count; ++i) {
            if (packed_info.sec_name[i] == raw_data.section_names[index] && packed_info.packed[i] > 0) {
                return true;
            }
        }
        return packed_info.sec_name.empty() && index < packed_info.packed.size() && packed_info.packed[index] > 0;
    }
}

namespace save_result {
    bool save_report_to_file(const std::string& output_path, const RawFileData& raw_data, const AnalysisResult& result) {
        std::ofstream file(output_path, std::ios::binary | std::ios::trunc);
        if (!file.is_open()) {
            return false;
        }
        file.write("\xEF\xBB\xBF", 3);

        file << "============================================================\n"
             << "                 PE ANALYZER REPORT\n"
             << "============================================================\n\n";

        file << "====================== GENERAL INFO ======================\n"
             << "File:                 " << raw_data.file_name << '\n'
             << "PE file parsed:       " << (raw_data.is_pe ? "Yes" : "No") << '\n'
             << "Sections:             " << raw_data.section_count << '\n'
             << "Entry point:          0x" << std::hex << raw_data.entry_point << std::dec << '\n'
             << "File data analyzed:   " << raw_data.raw_bytes.size() << " bytes\n"
             << "Final risk score:     " << result.risk_score << " / 100\n";
        if (!raw_data.header.empty()) {
            file << "Header:               " << raw_data.header << '\n';
        }
        file << "Text packed:          " << (result.text_packed ? "Yes" : "No") << '\n';
        if (result.text_entropy > 0.0) {
            file << std::fixed << std::setprecision(3)
                 << "Text entropy:         " << result.text_entropy << '\n'
                 << std::defaultfloat;
        }

        file << "\n===================== DIGITAL SIGNATURE ===================\n";
        if (!raw_data.sig_info.has_signature) {
            file << "Status: Not signed\n";
        }
        else {
            file << "Status: " << (raw_data.sig_info.is_valid ? "Valid" : "Invalid / broken") << '\n';
            const size_t signer_count = std::max(raw_data.sig_info.subject.size(), raw_data.sig_info.issuer.size());
            for (size_t i = 0; i < signer_count; ++i) {
                file << "Signer " << (i + 1) << ":\n";
                if (i < raw_data.sig_info.subject.size()) {
                    file << "  Subject: " << raw_data.sig_info.subject[i] << '\n';
                }
                if (i < raw_data.sig_info.issuer.size()) {
                    file << "  Issuer:  " << raw_data.sig_info.issuer[i] << '\n';
                }
            }
        }

        file << "\n========================= TLS CALLBACKS ===================\n";
        if (raw_data.tls_info.addr.empty()) {
            file << "No TLS callbacks found.\n";
        }
        else {
            file << "Zero-fill size: " << raw_data.tls_info.fill_zero << " bytes\n";
            for (size_t i = 0; i < raw_data.tls_info.addr.size(); ++i) {
                file << "  Callback " << (i + 1) << ": ";
                if (i < raw_data.tls_info.cool_addr.size()) {
                    file << raw_data.tls_info.cool_addr[i];
                }
                else {
                    file << "0x" << std::hex << raw_data.tls_info.addr[i] << std::dec;
                }
                file << '\n';
            }
        }

        file << "\n======================== PE SECTIONS =====================\n";
        const size_t section_count = std::min({
            raw_data.section_names.size(),
            raw_data.section_size.size(),
            raw_data.section_raw_size.size(),
            raw_data.section_virtual_size.size(),
            raw_data.section_character.size(),
            raw_data.section_virtual_add.size(),
            raw_data.section_offset.size(),
            raw_data.section_alignment.size(),
            raw_data.sections_entropy.size()
        });
        if (section_count == 0) {
            file << "No section data available.\n";
        }
        for (size_t i = 0; i < section_count; ++i) {
            const auto& entropy = raw_data.sections_entropy[i].comparison;
            file << "\nSection " << (i + 1) << ": " << raw_data.section_names[i] << '\n'
                 << "  Packing status:      " << (IsSectionPacked(raw_data, result, i) ? "Suspected" : "Normal") << '\n'
                 << "  Virtual address:     0x" << std::hex << raw_data.section_virtual_add[i] << std::dec << '\n'
                 << "  Raw offset:          0x" << std::hex << raw_data.section_offset[i] << std::dec << '\n'
                 << "  Virtual size:        " << raw_data.section_virtual_size[i] << " bytes\n"
                 << "  Raw size:            " << raw_data.section_raw_size[i] << " bytes\n"
                 << "  Section size:        " << raw_data.section_size[i] << " bytes\n"
                 << "  Characteristics:     0x" << std::hex << raw_data.section_character[i] << std::dec << '\n'
                 << "  Relocation pointer:  0x" << std::hex << raw_data.section_alignment[i] << std::dec << '\n'
                 << std::fixed << std::setprecision(3)
                 << "  Entropy (all):       " << entropy.entropy_all << " / 8\n"
                 << "  Entropy (no NULL):   " << entropy.entropy_no_null << " / 8\n"
                 << "  Entropy (no NOP):    " << entropy.entropy_no_nop << " / 8\n"
                 << "  Entropy (no INT3):   " << entropy.entropy_no_int3 << " / 8\n"
                 << "  Entropy (no all):    " << entropy.entropy_no_all << " / 8\n"
                 << "  NULL impact:         " << entropy.null_impact_pct << "%\n"
                 << "  NOP impact:          " << entropy.nop_impact_pct << "%\n"
                 << "  INT3 impact:         " << entropy.int3_impact_pct << "%\n"
                 << std::defaultfloat;

            for (const auto& signature : raw_data.sections_entropy[i].found_signatures) {
                if (signature.found) {
                    file << "  Signature:           " << EntropyFindingName(signature.type)
                         << " at offset 0x" << std::hex << signature.offset << std::dec << '\n';
                }
            }
        }

        file << "\n======================= IMPORTED DLLS ====================\n";
        file << "Count: " << raw_data.imported_dlls.size() << '\n';
        for (const auto& dll : raw_data.imported_dlls) {
            file << "  " << dll << '\n';
        }

        file << "\n==================== IMPORTED FUNCTIONS ==================\n";
        file << "Count: " << raw_data.imported_functions.size() << '\n';
        for (const auto& function : raw_data.imported_functions) {
            file << "  " << function << '\n';
        }

        file << "\n=================== EXTRACTED STRINGS ====================\n";
        file << "Printable ASCII strings from .rdata (minimum 4 characters): " << raw_data.raw_strings.size() << '\n';
        for (const auto& value : raw_data.raw_strings) {
            file << "  " << value << '\n';
        }

        file << "\n======================= YARA MATCHES =====================\n";
        if (result.yara_matches.empty()) {
            file << "No YARA rules matched.\n";
        }
        else {
            for (const auto& match : result.yara_matches) {
                file << "  " << match.rule_name << " (risk weight: +" << match.weight << ")\n";
            }
        }

        file << "\n====================== ASSEMBLY SCAN =====================\n"
             << "OLLVM / flattening detected: " << (result.ASM_SCAN.ollwm_obs ? "Yes" : "No") << '\n'
             << "Direct syscalls detected:    " << result.ASM_SCAN.direct_syscall << '\n'
             << "Anti-debug indicators:       " << (result.ASM_SCAN.anti_debug ? "Detected" : "None") << '\n'
             << "ROP-like pattern detected:   " << (result.ASM_SCAN.rop_find ? "Yes" : "No") << '\n'
             << "ROP-like gadgets:            " << result.ASM_SCAN.rop_count << '\n'
             << "RET instructions:            " << result.ASM_SCAN.all_ret << '\n'
             << "Assembly risk points:        " << result.ASM_SCAN.asm_risk << '\n';
        if (result.ASM_SCAN.asm_alert.empty()) {
            file << "No assembly alerts.\n";
        }
        else {
            file << "Assembly alerts:\n";
            for (const auto& warning : result.ASM_SCAN.asm_alert) {
                file << "  - " << warning << '\n';
            }
        }

        file << "\n======================= SCAN ALERTS ======================\n";
        if (result.alerts.empty()) {
            file << "No static-analysis alerts.\n";
        }
        else {
            for (const auto& alert : result.alerts) {
                file << "  - " << alert << '\n';
            }
        }
        if (result.chains.empty()) {
            file << "No behavioral chains recorded.\n";
        }
        else {
            file << "Behavioral chains:\n";
            for (const auto& chain : result.chains) {
                file << "  - " << chain << '\n';
            }
        }

        file << "\n============================================================\n"
             << "FINAL RISK SCORE: " << result.risk_score << " / 100\n"
             << "============================================================\n";
        file.flush();
        return file.good();
    }
}