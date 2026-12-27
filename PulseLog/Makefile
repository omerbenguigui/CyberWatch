CXXFLAGS = -std=c++20 -O2 -Wall -Wextra -Werror -pthread
pulselog: main.cpp monitor.hpp
	$(CXX) $(CXXFLAGS) main.cpp -o $@
.PHONY: test
test: pulselog
	$(CXX) $(CXXFLAGS) test.cpp -o tests
	./tests
	./pulselog example.txt

count: count.cpp monitor.hpp
	$(CXX) $(CXXFLAGS) count.cpp -o $@
test: count
