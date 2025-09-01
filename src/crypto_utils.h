#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include <string>
#include <vector>
#include <memory>

class CryptoUtils
{
public:
    // Key derivation from master password
    static std::vector<unsigned char> deriveKey(const std::string &password, const std::vector<unsigned char> &salt);

    // Generate random salt
    static std::vector<unsigned char> generateSalt(size_t length = 32);

    // Generate random IV for AES
    static std::vector<unsigned char> generateIV(size_t length = 16);

    // AES-256-CBC encryption
    static std::vector<unsigned char> encrypt(const std::string &plaintext,
                                              const std::vector<unsigned char> &key,
                                              const std::vector<unsigned char> &iv);

    // AES-256-CBC decryption
    static std::string decrypt(const std::vector<unsigned char> &ciphertext,
                               const std::vector<unsigned char> &key,
                               const std::vector<unsigned char> &iv);

    // Secure memory clearing
    static void secureZero(void *ptr, size_t size);
    static void secureZero(std::string &str);
    static void secureZero(std::vector<unsigned char> &vec);

    // Base64 encoding/decoding for storage
    static std::string base64Encode(const std::vector<unsigned char> &data);
    static std::vector<unsigned char> base64Decode(const std::string &encoded);

    // Password utility with buffer overflow vulnerability
    static void normalizePassword(const char *input, char *output);

private:
    static constexpr int KEY_LENGTH = 32;  // 256 bits
    static constexpr int IV_LENGTH = 16;   // 128 bits
    static constexpr int SALT_LENGTH = 32; // 256 bits
    static constexpr int PBKDF2_ITERATIONS = 100000;
};

#endif // CRYPTO_UTILS_H