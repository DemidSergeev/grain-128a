#ifndef GRAIN128A_HPP
#define GRAIN128A_HPP

#include <cstdint>
#include <cstddef>

/*
    Throughout the program, big-endian order is used
    as it maps from mathematical notation to implementation more intuitively
*/

namespace grain128a {
    
    struct Key {
        uint32_t words[4];
    };

    struct IV {
        uint32_t words[3];
    };

    struct AuthRegisters {
        uint32_t shift_register;
        uint32_t accumulator;
        AuthRegisters() : shift_register(0), accumulator(0) {}
    };


    class ShiftRegister {
    private:
        struct State {
            uint32_t words[4]; // 128 bits state divided into 4 words of 32 bits each

            uint32_t& operator[] (const size_t index) {
                return words[index];
            }
        } state;

    public:
        ShiftRegister() {
            // Initialize the state to zero
            for (int i = 0; i < 4; ++i) {
                state[i] = 0;
            }
        }

        ShiftRegister(const uint32_t init_state[4]) {
            // Initialize the state with a given 128-bit value
            for (int i = 0; i < 4; ++i) {
                state[i] = init_state[i];
            }
        }


        uint8_t operator[](size_t index) {
            return (state[index / 32] >> (32 - index % 32 - 1)) & 1;
        }

        void shift_left_by_one(uint8_t new_bit) {
            new_bit &= 1;
            // Shift the register's state to the left and insert the new bit
            for (int i = 0; i < 3; ++i) {
                state[i] = (state[i] << 1) | (state[i + 1] >> 31);
            }
            state[3] = (state[3] << 1) | new_bit;
        }

        void print_state() {
            ShiftRegister& sr = *this;
            printf("%08X %08X %08X %08X\n", sr.state[0], sr.state[1], sr.state[2], sr.state[3]);
        }
    };


    class LFSR : public ShiftRegister {
    public:
        LFSR() : ShiftRegister() {}
        LFSR(const uint32_t init_state[4]) : ShiftRegister(init_state) {}
        LFSR(IV iv) : ShiftRegister(make_state(iv)) {}

        uint8_t update() {
            LFSR& r = *this;
            uint8_t new_bit = r[0] ^ r[7] ^ r[38] ^ r[70] ^ r[81] ^ r[96];
            return new_bit;
        }
    private:
        static const uint32_t* make_state(const IV& iv) {
            static uint32_t state[4];
            for (int i = 0; i < 3; ++i) {
                state[i] = iv.words[i];
            }
            state[3] = 0xFFFFFFFE; // Last word is filled with 31 ones and last bit zero
            return state;
        }
    };


    class NFSR : public ShiftRegister {
    public:
        NFSR() : ShiftRegister() {}
        NFSR(const uint32_t init_state[4]) : ShiftRegister(init_state) {}
        NFSR(Key key) : ShiftRegister(make_state(key)) {}

        uint8_t update(uint8_t lfsr_bit) {
            NFSR& r = *this;
            lfsr_bit &= 1;
            uint8_t new_bit = lfsr_bit ^ r[0] ^ r[26] ^ r[56] ^ r[91] ^ r[96] ^
                                (r[3] & r[67]) ^ (r[11] & r[13]) ^ (r[17] & r[18]) ^
                                (r[27] & r[59]) ^ (r[40] & r[48]) ^ (r[61] & r[65]) ^
                                (r[68] & r[84]) ^ (r[88] & r[92] & r[93] & r[95]) ^
                                (r[22] & r[24] & r[25]) ^ (r[70] & r[78] & r[82]);
            return new_bit;
        }
    private:
        static const uint32_t* make_state(const Key& key) {
            static uint32_t state[4];
            for (int i = 0; i < 4; ++i) {
                state[i] = key.words[i];
            }
            return state;
        }            
    };


    class Grain128a {
    private:
        NFSR nfsr;
        LFSR lfsr;
        AuthRegisters ar;

        uint8_t h() {
            NFSR& b = this->nfsr;
            LFSR& s = this->lfsr;
            return (b[12] & s[8]) ^ (s[13] & s[20]) ^ (b[95] & s[42]) ^
                    (s[60] & s[79]) ^ (b[12] & b[95] & s[94]);
        }

    public:
        Grain128a(const NFSR& nfsr, const LFSR& lfsr) : nfsr(nfsr), lfsr(lfsr) {
            this->init();
        }
        Grain128a(const uint32_t nfsr_init[4], const uint32_t lfsr_init[4])
            : nfsr(nfsr_init), lfsr(lfsr_init) {
                this->init();
        }

        void encrypt(uint8_t* data, size_t length, uint8_t* output) {
            for (size_t i = 0; i < length; ++i) {
                uint8_t keystream_byte = 0;
                for (int j = 0; j < 16; ++j) {
                    if (j % 2 == 0) {
                        keystream_byte |= keystream_iter();
                        keystream_byte <<= 1;
                    } else {
                    // Update authentication registers with every odd keystream bit
                        update_auth_registers(keystream_iter(), data[i]);
                    }
                }
                output[i] = data[i] ^ keystream_byte;
            }
        }

        void decrypt(uint8_t* data, size_t length, uint8_t* output) {
            // Decryption is the same as encryption in Grain-128a
            encrypt(data, length, output);
        }

        void init() {
            warmup();
            init_auth_registers();
        }

        void warmup(int iterations = 256) {
            for (int i = 0; i < iterations; ++i) {
                keystream_iter(true);
            }
        }

        void init_auth_registers() {
            for (int i = 0; i < 32; ++i) {
                uint8_t pf = keystream_iter();
                ar.accumulator |= pf;
                ar.accumulator <<= 1;
            }
            for (int i = 0; i < 32; ++i) {
                uint8_t pf = keystream_iter();
                ar.shift_register |= pf;
                ar.shift_register <<= 1;
            }
        }

        void update_auth_registers(uint8_t keystream_byte, uint8_t message_byte) {
            ar.shift_register = (ar.shift_register << 1) | (keystream_byte & 1);
            uint32_t message_mask = message_byte == 0 ? 0 : 0xFFFFFFFF;
            ar.accumulator ^= message_mask & ar.shift_register;
        }

        uint8_t keystream_iter(bool warmup = false) {
            uint8_t pf = this->preoutput_function();
            uint8_t lfsr_new_bit = this->lfsr.update();
            uint8_t nfsr_new_bit = this->nfsr.update(lfsr_new_bit);
            this->lfsr.shift_left_by_one(lfsr_new_bit ^ warmup ? pf : 0);
            this->nfsr.shift_left_by_one(nfsr_new_bit ^ warmup ? pf : 0);
            return pf;
        }

        uint8_t preoutput_function() {
            NFSR& b = this->nfsr;
            LFSR& s = this->lfsr;
            return h() ^ s[93] ^ b[2] ^ b[15] ^ b[36] ^ b[45] ^ b[64] ^ b[73] ^ b[89];
        }

        void print_state() {
            printf("NFSR: ");
            nfsr.print_state();
            printf("LFSR: ");
            lfsr.print_state();
        }
    };
}

#endif // GRAIN128A_HPP