#pragma once
#include <array>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace pulse {
struct Summary {
    std::size_t info{}, warnings{}, errors{}, other{};
    void add(std::string_view line) {
        auto level = line.substr(0, line.find_first_of(" \t\r"));
        if (level == "ERROR") ++errors;
        else if (level == "WARN") ++warnings;
        else if (level == "INFO") ++info;
        else ++other;
    }
};

class Batch {
    std::vector<Summary> totals;
    std::vector<int> status;
public:
    explicit Batch(std::size_t n): totals(n), status(n) {}
    void read(const std::vector<std::string>& paths) {
        if (paths.size() != totals.size()) throw std::invalid_argument("input count");
        // Each worker writes only its own slot. jthread joins before read returns.
        std::vector<std::jthread> jobs;
        for (std::size_t i=0; i<paths.size(); ++i) {
            jobs.emplace_back([&,i] {
                std::ifstream input(paths[i]);
                totals[i] = {};
                std::string line;
                while (std::getline(input,line)) totals[i].add(line);
                status[i] = input.eof() && !input.bad();
            });
        }
    }
    const Summary& result(std::size_t i) const {
        if (!status.at(i)) throw std::runtime_error("unreadable log " + std::to_string(i+1));
        return totals.at(i);
    }
};

struct Cpu {
    std::uint64_t total{}, idle{};
    static Cpu parse(const std::string& row) {
        std::istringstream in(row);
        std::string label;
        std::array<std::uint64_t,8> ticks{};
        if (!(in >> label) || label!="cpu") throw std::runtime_error("missing CPU statistics");
        Cpu cpu;
        for(auto& tick:ticks) {
            if (!(in>>tick)) throw std::runtime_error("short CPU statistics");
            cpu.total += tick;
        }
        cpu.idle = ticks[3]+ticks[4];
        return cpu;
    }
    double busySince(Cpu start) const {
        if (total<=start.total || idle<start.idle || idle-start.idle>total-start.total)
            throw std::runtime_error("invalid sampling interval");
        return 100.0*(1.0-double(idle-start.idle)/double(total-start.total));
    }
};
inline std::uint64_t availableKiB(std::istream& input) {
    std::string key,unit;
    std::uint64_t value;
    while(input>>key>>value>>unit)
        if(key=="MemAvailable:" && unit=="kB") return value;
    throw std::runtime_error("MemAvailable unavailable");
}
}
