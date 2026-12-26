#include "../GhidraIOS/CoreBridge.h"
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1], std::ios::binary);
    if (!input) return 3;
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), {});
    char *result = gi_analyze(bytes.data(), bytes.size());
    if (!result) return 4;
    std::cout << result << '\n'; gi_free(result); return 0;
}
