#include "monitor.hpp"
#include <cassert>
int main() {
    try { pulse::Cpu::parse("cpu 3"); assert(false); } catch(const std::runtime_error&){}
    auto a=pulse::Cpu::parse("cpu 1 1 1 5 1 1 1 1 99 99");
    auto b=pulse::Cpu::parse("cpu 2 1 1 6 1 1 1 1");
    assert(b.busySince(a)==50);
    try { b.busySince(b); assert(false); } catch(const std::runtime_error&){}
    std::istringstream memory("MemTotal: 999 kB\nMemAvailable: 812 kB");
    assert(pulse::availableKiB(memory)==812);
    pulse::Batch batch(3);
    batch.read({"example.txt","example.txt","missing-fixture"});
    assert(batch.result(0).errors==1 && batch.result(1).warnings==2);
    assert(batch.result(1).other==1);
    try { batch.result(2); assert(false); } catch(const std::runtime_error&){}
}
