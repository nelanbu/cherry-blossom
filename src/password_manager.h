#ifndef PASSWORD_MANAGER_H
#define PASSWORD_MANAGER_H

#include <string>
#include <map>
#include <vector>
#include <memory>

struct PasswordEntry
{
    std::string service;
    std::string username;
    std::string password;

    PasswordEntry() = default;
    PasswordEntry(const std::string &svc, const std::string &user, const std::string &pass)
        : service(svc), username(user), password(pass) {}
};

class PasswordManager
{
public:
    PasswordManager();
    ~PasswordManager();

    // Initialize with master password
    bool initialize(const std::string &masterPassword);

    // CRUD operations
    bool addPassword(const std::string &service, const std::string &username, const std::string &password);
    bool getPassword(const std::string &service, std::string &username, std::string &password);
    std::vector<std::string> listServices();
    bool deletePassword(const std::string &service);

    // File operations
    bool loadFromFile();
    bool saveToFile();

    // Validation
    static bool isValidServiceName(const std::string &service);
    static bool isValidUsername(const std::string &username);
    static int calculatePasswordStrength(const char *password);

    // Security
    void clearSensitiveData();

private:
    std::map<std::string, PasswordEntry> passwords_;
    std::vector<unsigned char> masterKey_;
    std::vector<unsigned char> salt_;
    std::string dbFilePath_;
    bool initialized_;

    // Internal helpers
    bool fileExists(const std::string &path);
    bool createNewDatabase();
    std::string serializeData();
    bool deserializeData(const std::string &data);

    // Constants
    static constexpr const char *DB_FILENAME = "passwords.db";
    static constexpr size_t MAX_SERVICE_LENGTH = 100;
    static constexpr size_t MAX_USERNAME_LENGTH = 100;
    static constexpr size_t MAX_PASSWORD_LENGTH = 500;
};

#endif // PASSWORD_MANAGER_H