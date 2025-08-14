#ifndef UTILS_HPP
#define UTILS_HPP

#include <random>
#include <chrono>
#include <functional>
#include "grain128a.hpp"

namespace grain128a {
    uint32_t random_uint32() {
        static std::random_device rd;  // Obtain a random number from hardware
        static std::mt19937 mt(rd());   // Seed the generator
        std::uniform_int_distribution<uint32_t> dist; // Define the range

        return dist(mt); // Generate a random number
    }

    Key random_key() {
        return Key {
            random_uint32(), random_uint32(), random_uint32(), random_uint32()
        };
    }

    IV random_iv() {
        return IV {
            random_uint32(), random_uint32(), random_uint32()
        };
    }

    int64_t measure_execution_time(const std::function<void()>& func) {
        auto start = std::chrono::high_resolution_clock::now();
        func();
        auto end = std::chrono::high_resolution_clock::now();
        return std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
    }

    void print_hex(const uint8_t* data, size_t length) {
        std::cout << std::hex;
        for (size_t i = 0; i < length; ++i) {
            std::cout << static_cast<int>(data[i]);
        }
        std::cout << std::dec << std::endl;
    }
}

#endif // UTILS_HPP