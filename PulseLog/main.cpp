#include "monitor.hpp"
#include <iostream>
#include <chrono>
#include <iomanip>

pulse::Cpu sample() {
    std::ifstream stat("/proc/stat");
    std::string line;
    std::getline(stat,line);
    return pulse::Cpu::parse(line);
}
int main(int argc,char** argv) try {
    if(argc>17) throw std::invalid_argument("Usage: pulselog [up to 16 local text files]");
    std::vector<std::string> files(argv+1,argv+argc);
    auto start=sample();
    pulse::Batch batch(files.size());
    batch.read(files);
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    std::ifstream mem("/proc/meminfo");
    std::cout<<std::fixed<<std::setprecision(1)<<"CPU busy "<<sample().busySince(start)
             <<"% | Available "<<pulse::availableKiB(mem)/1024<<" MiB\n";
    for(std::size_t i=0;i<files.size();++i) {
        const auto& s=batch.result(i);
        std::cout<<"Log "<<i+1<<"  INFO "<<s.info<<"  WARN "<<s.warnings
                 <<"  ERROR "<<s.errors<<"  other "<<s.other<<'\n';
    }
} catch(const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
