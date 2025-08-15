#include <iostream>
#include "grain128a.hpp"
#include "utils.hpp"
#include <cstring>

using namespace grain128a;

int main() {
    NFSR nfsr {grain128a::random_key()};
    LFSR lfsr {grain128a::random_iv()};
    Grain128a encryptor {nfsr, lfsr}, decryptor {nfsr, lfsr};

    char message[] = "Hello, Grain-128a!";
    size_t length = strlen(message);
    uint8_t* data = reinterpret_cast<uint8_t*>(message);
    uint8_t* output = new uint8_t[length];

    printf("Original message: \n");
    print_hex(data, length);

    encryptor.encrypt(data, length, output);

    printf("Encrypted message: \n");
    print_hex(output, length);

    for (size_t i = 0; i < length; ++i) {
        data[i] = 0;
    }

    decryptor.decrypt(output, length, data);

    printf("Decrypted message: \n");
    print_hex(data, length);

    delete[] output;
    return 0;
}