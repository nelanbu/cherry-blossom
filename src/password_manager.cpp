#include "password_manager.h"
#include "crypto_utils.h"
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <regex>
#include <sys/stat.h>

PasswordManager::PasswordManager()
    : dbFilePath_(DB_FILENAME), initialized_(false)
{
}

PasswordManager::~PasswordManager()
{
    clearSensitiveData();
}

bool PasswordManager::initialize(const std::string &masterPassword)
{
    try
    {
        if (fileExists(dbFilePath_))
        {
            // Load existing database
            if (!loadFromFile())
            {
                return false;
            }

            // Verify master password by attempting to decrypt
            std::vector<unsigned char> testKey = CryptoUtils::deriveKey(masterPassword, salt_);
            masterKey_ = testKey;

            // Try to deserialize data to verify password
            std::ifstream file(dbFilePath_, std::ios::binary);
            if (!file.is_open())
            {
                return false;
            }

            // Skip salt (already read)
            file.seekg(salt_.size());

            // Read IV
            std::vector<unsigned char> iv(16);
            file.read(reinterpret_cast<char *>(iv.data()), iv.size());

            // Read encrypted data
            std::vector<unsigned char> encryptedData;
            file.seekg(0, std::ios::end);
            size_t fileSize = file.tellg();
            size_t dataSize = fileSize - salt_.size() - iv.size();

            encryptedData.resize(dataSize);
            file.seekg(salt_.size() + iv.size());
            file.read(reinterpret_cast<char *>(encryptedData.data()), dataSize);
            file.close();

            // Try to decrypt
            std::string decryptedData = CryptoUtils::decrypt(encryptedData, masterKey_, iv);
            if (!deserializeData(decryptedData))
            {
                CryptoUtils::secureZero(masterKey_);
                return false;
            }
        }
        else
        {
            // Create new database
            salt_ = CryptoUtils::generateSalt();
            masterKey_ = CryptoUtils::deriveKey(masterPassword, salt_);

            if (!createNewDatabase())
            {
                CryptoUtils::secureZero(masterKey_);
                return false;
            }
        }

        initialized_ = true;
        return true;
    }
    catch (const std::exception &e)
    {
        std::cerr << "Initialization error: " << e.what() << std::endl;
        CryptoUtils::secureZero(masterKey_);
        return false;
    }
}

bool PasswordManager::addPassword(const std::string &service, const std::string &username, const std::string &password)
{
    if (!initialized_)
    {
        return false;
    }

    if (!isValidServiceName(service) || !isValidUsername(username) || password.length() > MAX_PASSWORD_LENGTH)
    {
        return false;
    }

    passwords_[service] = PasswordEntry(service, username, password);
    return saveToFile();
}

bool PasswordManager::getPassword(const std::string &service, std::string &username, std::string &password)
{
    if (!initialized_)
    {
        return false;
    }

    auto it = passwords_.find(service);
    if (it != passwords_.end())
    {
        username = it->second.username;
        password = it->second.password;
        return true;
    }

    return false;
}

std::vector<std::string> PasswordManager::listServices()
{
    std::vector<std::string> services;

    if (!initialized_)
    {
        return services;
    }

    for (const auto &pair : passwords_)
    {
        services.push_back(pair.first);
    }

    std::sort(services.begin(), services.end());
    return services;
}

bool PasswordManager::deletePassword(const std::string &service)
{
    if (!initialized_)
    {
        return false;
    }

    auto it = passwords_.find(service);
    if (it != passwords_.end())
    {
        // Clear sensitive data before erasing
        CryptoUtils::secureZero(const_cast<std::string &>(it->second.username));
        CryptoUtils::secureZero(const_cast<std::string &>(it->second.password));
        passwords_.erase(it);
        return saveToFile();
    }

    return false;
}

bool PasswordManager::loadFromFile()
{
    std::ifstream file(dbFilePath_, std::ios::binary);
    if (!file.is_open())
    {
        return false;
    }

    // Read salt
    salt_.resize(32);
    file.read(reinterpret_cast<char *>(salt_.data()), salt_.size());

    file.close();
    return true;
}

bool PasswordManager::saveToFile()
{
    if (!initialized_)
    {
        return false;
    }

    try
    {
        // Serialize data
        std::string serializedData = serializeData();

        // Generate IV
        std::vector<unsigned char> iv = CryptoUtils::generateIV();

        // Encrypt data
        std::vector<unsigned char> encryptedData = CryptoUtils::encrypt(serializedData, masterKey_, iv);

        // Write to file
        std::ofstream file(dbFilePath_, std::ios::binary);
        if (!file.is_open())
        {
            return false;
        }

        // Write salt, IV, then encrypted data
        file.write(reinterpret_cast<const char *>(salt_.data()), salt_.size());
        file.write(reinterpret_cast<const char *>(iv.data()), iv.size());
        file.write(reinterpret_cast<const char *>(encryptedData.data()), encryptedData.size());

        file.close();

        // Set file permissions (owner read/write only)
        chmod(dbFilePath_.c_str(), S_IRUSR | S_IWUSR);

        // Clear sensitive data
        CryptoUtils::secureZero(serializedData);
        CryptoUtils::secureZero(iv);
        CryptoUtils::secureZero(encryptedData);

        return true;
    }
    catch (const std::exception &e)
    {
        std::cerr << "Save error: " << e.what() << std::endl;
        return false;
    }
}

bool PasswordManager::isValidServiceName(const std::string &service)
{
    if (service.empty() || service.length() > MAX_SERVICE_LENGTH)
    {
        return false;
    }

    // Allow alphanumeric, spaces, dots, dashes, underscores
    std::regex validPattern("^[a-zA-Z0-9\\s._-]+$");
    return std::regex_match(service, validPattern);
}

bool PasswordManager::isValidUsername(const std::string &username)
{
    if (username.empty() || username.length() > MAX_USERNAME_LENGTH)
    {
        return false;
    }

    // Allow alphanumeric, @, dots, dashes, underscores
    std::regex validPattern("^[a-zA-Z0-9@._-]+$");
    return std::regex_match(username, validPattern);
}

int PasswordManager::calculatePasswordStrength(const char *password)
{

    int strength = 0;
    int length = 0;
    bool hasUpper = false, hasLower = false, hasDigit = false, hasSpecial = false;

    while (password[length] != '\0')
    {
        char c = password[length];

        if (c >= 'A' && c <= 'Z')
            hasUpper = true;
        else if (c >= 'a' && c <= 'z')
            hasLower = true;
        else if (c >= '0' && c <= '9')
            hasDigit = true;
        else
            hasSpecial = true;

        length++;
    }

    // Calculate strength score
    if (length >= 8)
        strength += 2;
    if (length >= 12)
        strength += 1;
    if (hasUpper)
        strength += 1;
    if (hasLower)
        strength += 1;
    if (hasDigit)
        strength += 1;
    if (hasSpecial)
        strength += 2;

    return strength; // 0-8 scale
}

void PasswordManager::clearSensitiveData()
{
    // Clear all password entries
    for (auto &pair : passwords_)
    {
        CryptoUtils::secureZero(const_cast<std::string &>(pair.second.username));
        CryptoUtils::secureZero(const_cast<std::string &>(pair.second.password));
    }
    passwords_.clear();

    // Clear master key and salt
    CryptoUtils::secureZero(masterKey_);
    CryptoUtils::secureZero(salt_);

    initialized_ = false;
}

bool PasswordManager::fileExists(const std::string &path)
{
    struct stat buffer;
    return (stat(path.c_str(), &buffer) == 0);
}

bool PasswordManager::createNewDatabase()
{
    // Create empty database file
    std::ofstream file(dbFilePath_, std::ios::binary);
    if (!file.is_open())
    {
        return false;
    }

    // Write salt and empty encrypted data
    std::vector<unsigned char> iv = CryptoUtils::generateIV();
    std::vector<unsigned char> emptyData = CryptoUtils::encrypt("", masterKey_, iv);

    file.write(reinterpret_cast<const char *>(salt_.data()), salt_.size());
    file.write(reinterpret_cast<const char *>(iv.data()), iv.size());
    file.write(reinterpret_cast<const char *>(emptyData.data()), emptyData.size());

    file.close();

    // Set file permissions
    chmod(dbFilePath_.c_str(), S_IRUSR | S_IWUSR);

    return true;
}

std::string PasswordManager::serializeData()
{
    std::ostringstream oss;

    for (const auto &pair : passwords_)
    {
        const PasswordEntry &entry = pair.second;
        oss << entry.service << "\n"
            << entry.username << "\n"
            << entry.password << "\n---\n";
    }

    return oss.str();
}

bool PasswordManager::deserializeData(const std::string &data)
{
    passwords_.clear();

    if (data.empty())
    {
        return true; // Empty database is valid
    }

    std::istringstream iss(data);
    std::string line;

    while (std::getline(iss, line))
    {
        if (line.empty())
            continue;

        std::string service = line;
        std::string username, password;

        if (!std::getline(iss, username) || !std::getline(iss, password))
        {
            return false;
        }

        // Skip separator line
        std::getline(iss, line);
        if (line != "---")
        {
            return false;
        }

        passwords_[service] = PasswordEntry(service, username, password);
    }

    return true;
}