#include "monitor.hpp"
#include <filesystem>
#include <iostream>

int main(int argc, char** argv) try {
    if (argc < 2 || argc > 17) return 2;
    std::vector<std::string> paths(argv+1, argv+argc);
    for (const auto& path : paths)
        if (!std::filesystem::is_regular_file(path) ||
            std::filesystem::file_size(path) > 8*1024*1024) return 2;
    pulse::Batch batch(paths.size());
    batch.read(paths);
    std::ostringstream output;
    output << "[";
    for (std::size_t i=0; i<paths.size(); ++i) {
        const auto& s=batch.result(i);
        if (i) output << ",";
        output << "[" << s.info << "," << s.warnings << "," << s.errors << "," << s.other << "]";
    }
    std::cout << output.str() << "]\n";
} catch (const std::exception&) {
    return 1;
}
