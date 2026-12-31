#include <iostream>
#include <filesystem>
#include <vector>
#include <string>
#include <qadmimes.hpp>

namespace fs = std::filesystem;

static void print_usage() {
    std::cout << "Usage: qadmimes [-b] <file_or_dir>..." << std::endl;
}

static bool process_single_path(const fs::path& file_path, const bool brief, const bool force_filename) {
    if (!fs::exists(file_path)) {
        std::cerr << "Cannot open '" << file_path.string() << "' (No such file or directory)" << std::endl;
        return false;
    }

    if (fs::is_directory(file_path)) {
        bool ok = true;
        for (const auto& entry : fs::recursive_directory_iterator(file_path)) {
            if (entry.is_regular_file()) {
                ok = process_single_path(entry.path(), brief, true) && ok;
            }
        }
        return ok;
    }

    try {
        const std::string_view mime_type = qadmimes::MimeDetector::detect(file_path);
        if (brief && !force_filename) {
            std::cout << mime_type << std::endl;
        } else {
            std::cout << file_path.string() << ": " << mime_type << std::endl;
        }
    } catch (const std::exception& e) {
        std::cerr << "Error processing " << file_path << ": " << e.what() << std::endl;
        return false;
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return EXIT_SUCCESS;
    }

    bool brief = false;
    std::vector<std::string> paths;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--version") {
            std::cout << QADMIMES_VERSION << std::endl;
            return EXIT_SUCCESS;
        } else if (arg == "-h" || arg == "--help") {
            print_usage();
            return EXIT_SUCCESS;
        } else if (arg == "-b" || arg == "--brief") {
            brief = true;
        } else {
            paths.push_back(arg);
        }
    }

    if (paths.empty()) {
        print_usage();
        return EXIT_FAILURE;
    }

    bool ok = true;
    for (const auto& p : paths) {
        ok = process_single_path(p, brief, false) && ok;
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
