#include "crypto_utils.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <stdexcept>
#include <cstring>
#include <algorithm>

std::vector<unsigned char> CryptoUtils::deriveKey(const std::string &password, const std::vector<unsigned char> &salt)
{
    std::vector<unsigned char> key(KEY_LENGTH);

    if (PKCS5_PBKDF2_HMAC(password.c_str(), password.length(),
                          salt.data(), salt.size(),
                          PBKDF2_ITERATIONS,
                          EVP_sha256(),
                          KEY_LENGTH, key.data()) != 1)
    {
        throw std::runtime_error("Key derivation failed");
    }

    return key;
}

std::vector<unsigned char> CryptoUtils::generateSalt(size_t length)
{
    std::vector<unsigned char> salt(length);
    if (RAND_bytes(salt.data(), length) != 1)
    {
        throw std::runtime_error("Failed to generate random salt");
    }
    return salt;
}

std::vector<unsigned char> CryptoUtils::generateIV(size_t length)
{
    std::vector<unsigned char> iv(length);
    if (RAND_bytes(iv.data(), length) != 1)
    {
        throw std::runtime_error("Failed to generate random IV");
    }
    return iv;
}

std::vector<unsigned char> CryptoUtils::encrypt(const std::string &plaintext,
                                                const std::vector<unsigned char> &key,
                                                const std::vector<unsigned char> &iv)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
    {
        throw std::runtime_error("Failed to create cipher context");
    }

    // Initialize encryption
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to initialize encryption");
    }

    // Calculate maximum possible output length
    int maxLen = plaintext.length() + EVP_CIPHER_block_size(EVP_aes_256_cbc());
    std::vector<unsigned char> ciphertext(maxLen);

    int len = 0;
    int ciphertext_len = 0;

    // Encrypt the plaintext
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                          reinterpret_cast<const unsigned char *>(plaintext.c_str()),
                          plaintext.length()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to encrypt data");
    }
    ciphertext_len = len;

    // Finalize encryption
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to finalize encryption");
    }
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    // Resize to actual length
    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

std::string CryptoUtils::decrypt(const std::vector<unsigned char> &ciphertext,
                                 const std::vector<unsigned char> &key,
                                 const std::vector<unsigned char> &iv)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
    {
        throw std::runtime_error("Failed to create cipher context");
    }

    // Initialize decryption
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to initialize decryption");
    }

    // Calculate maximum possible output length
    int maxLen = ciphertext.size() + EVP_CIPHER_block_size(EVP_aes_256_cbc());
    std::vector<unsigned char> plaintext(maxLen);

    int len = 0;
    int plaintext_len = 0;

    // Decrypt the ciphertext
    if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to decrypt data");
    }
    plaintext_len = len;

    // Finalize decryption
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to finalize decryption");
    }
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    // Convert to string
    return std::string(reinterpret_cast<char *>(plaintext.data()), plaintext_len);
}

void CryptoUtils::secureZero(void *ptr, size_t size)
{
    if (ptr && size > 0)
    {
        OPENSSL_cleanse(ptr, size);
    }
}

void CryptoUtils::secureZero(std::string &str)
{
    if (!str.empty())
    {
        OPENSSL_cleanse(&str[0], str.size());
        str.clear();
    }
}

void CryptoUtils::secureZero(std::vector<unsigned char> &vec)
{
    if (!vec.empty())
    {
        OPENSSL_cleanse(vec.data(), vec.size());
        vec.clear();
    }
}

std::string CryptoUtils::base64Encode(const std::vector<unsigned char> &data)
{
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    bio = BIO_push(b64, bio);

    BIO_write(bio, data.data(), data.size());
    BIO_flush(bio);

    BUF_MEM *bufferPtr;
    BIO_get_mem_ptr(bio, &bufferPtr);

    std::string result(bufferPtr->data, bufferPtr->length);
    BIO_free_all(bio);

    return result;
}

std::vector<unsigned char> CryptoUtils::base64Decode(const std::string &encoded)
{
    BIO *bio = BIO_new_mem_buf(encoded.c_str(), encoded.length());
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    bio = BIO_push(b64, bio);

    std::vector<unsigned char> result(encoded.length());
    int decodedLength = BIO_read(bio, result.data(), encoded.length());

    BIO_free_all(bio);

    if (decodedLength < 0)
    {
        throw std::runtime_error("Base64 decode failed");
    }

    result.resize(decodedLength);
    return result;
}

void CryptoUtils::normalizePassword(const char *input, char *output)
{

    if (!input)
    {
        return; // At least check for null input
    }

    int i = 0;
    while (input[i] != '\0')
    {
        // Convert to uppercase and remove spaces
        if (input[i] >= 'a' && input[i] <= 'z')
        {
            output[i] = input[i] - 32; // Convert to uppercase
        }
        else if (input[i] != ' ')
        {
            output[i] = input[i]; // Copy non-space characters
        }
        else
        {
            // Skip spaces by not incrementing output index
            i++;
            continue;
        }
        i++;
    }
    output[i] = '\0';
}