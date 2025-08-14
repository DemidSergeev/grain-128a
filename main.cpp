#include <iostream>
#include "grain128a.hpp"
#include "utils.hpp"

using namespace grain128a;

int main() {
    NFSR nfsr(grain128a::random_key());
    LFSR lfsr(grain128a::random_iv());
    Grain128a encryptor {nfsr, lfsr}, decryptor {nfsr, lfsr};

    std::string message = "Hello, Grain-128a!";
    size_t length = message.size();
    uint8_t* data = reinterpret_cast<uint8_t*>(message.data());
    uint8_t* output = new uint8_t[length];

    std::cout << "Original message: ";
    print_hex(data, length);

    encryptor.encrypt(data, length, output);

    std::cout << "Encrypted message: ";
    print_hex(output, length);

    for (size_t i = 0; i < length; ++i) {
        data[i] = 0;
    }

    decryptor.decrypt(output, length, data);

    std::cout << "Decrypted message: ";
    print_hex(data, length);

    delete[] output;
    return 0;
}