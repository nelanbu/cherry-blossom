#include <iostream>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <limits>
#include "password_manager.h"
#include "crypto_utils.h"

class SecureInput
{
public:
    static std::string getPassword(const std::string &prompt)
    {
        std::cout << prompt;
        std::cout.flush();

        // Disable echo
        struct termios oldTermios, newTermios;
        tcgetattr(STDIN_FILENO, &oldTermios);
        newTermios = oldTermios;
        newTermios.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &newTermios);

        std::string password;
        std::getline(std::cin, password);

        // Restore echo
        tcsetattr(STDIN_FILENO, TCSANOW, &oldTermios);
        std::cout << std::endl;

        return password;
    }

    static std::string getInput(const std::string &prompt)
    {
        std::cout << prompt;
        std::string input;
        std::getline(std::cin, input);
        return input;
    }

    static int getChoice(const std::string &prompt, int min, int max)
    {
        int choice;
        while (true)
        {
            std::cout << prompt;
            if (std::cin >> choice && choice >= min && choice <= max)
            {
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                return choice;
            }

            std::cout << "Invalid choice. Please enter a number between " << min << " and " << max << ".\n";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        }
    }
};

class PasswordManagerApp
{
private:
    PasswordManager manager_;
    bool running_;

public:
    PasswordManagerApp() : running_(false) {}

    bool initialize()
    {
        std::cout << "=== Cherry Blossom Password Manager ===\n\n";

        std::string masterPassword = SecureInput::getPassword("Enter master password: ");

        if (masterPassword.empty())
        {
            std::cout << "Master password cannot be empty.\n";
            CryptoUtils::secureZero(masterPassword);
            return false;
        }

        bool success = manager_.initialize(masterPassword);
        CryptoUtils::secureZero(masterPassword);

        if (!success)
        {
            std::cout << "Failed to initialize password manager. Invalid master password or database corruption.\n";
            return false;
        }

        std::cout << "Password manager initialized successfully!\n\n";
        return true;
    }

    void run()
    {
        if (!initialize())
        {
            return;
        }

        running_ = true;

        while (running_)
        {
            showMenu();
            int choice = SecureInput::getChoice("Choice: ", 1, 5);

            switch (choice)
            {
            case 1:
                addPassword();
                break;
            case 2:
                getPassword();
                break;
            case 3:
                listServices();
                break;
            case 4:
                deletePassword();
                break;
            case 5:
                running_ = false;
                break;
            }

            if (running_)
            {
                std::cout << "\nPress Enter to continue...";
                std::cin.get();
            }
        }

        std::cout << "Goodbye!\n";
    }

private:
    void showMenu()
    {
        std::cout << "\n=== Main Menu ===\n";
        std::cout << "1. Add password\n";
        std::cout << "2. Get password\n";
        std::cout << "3. List services\n";
        std::cout << "4. Delete password\n";
        std::cout << "5. Exit\n";
    }

    void addPassword()
    {
        std::cout << "\n=== Add Password ===\n";

        std::string service = SecureInput::getInput("Service name: ");
        if (service.empty())
        {
            std::cout << "Service name cannot be empty.\n";
            return;
        }

        std::string username = SecureInput::getInput("Username: ");
        if (username.empty())
        {
            std::cout << "Username cannot be empty.\n";
            return;
        }

        std::string password = SecureInput::getPassword("Password: ");
        if (password.empty())
        {
            std::cout << "Password cannot be empty.\n";
            CryptoUtils::secureZero(password);
            return;
        }

        if (manager_.addPassword(service, username, password))
        {
            std::cout << "Password saved successfully!\n";
        }
        else
        {
            std::cout << "Failed to save password. Check input validation.\n";
        }

        // Clear sensitive data
        CryptoUtils::secureZero(password);
    }

    void getPassword()
    {
        std::cout << "\n=== Get Password ===\n";

        std::string service = SecureInput::getInput("Service name: ");
        if (service.empty())
        {
            std::cout << "Service name cannot be empty.\n";
            return;
        }

        std::string username, password;
        if (manager_.getPassword(service, username, password))
        {
            std::cout << "Service: " << service << "\n";
            std::cout << "Username: " << username << "\n";
            std::cout << "Password: " << password << "\n";

            // Clear sensitive data
            CryptoUtils::secureZero(password);
        }
        else
        {
            std::cout << "Password not found for service: " << service << "\n";
        }
    }

    void listServices()
    {
        std::cout << "\n=== Stored Services ===\n";

        auto services = manager_.listServices();
        if (services.empty())
        {
            std::cout << "No services stored.\n";
        }
        else
        {
            for (size_t i = 0; i < services.size(); ++i)
            {
                std::cout << (i + 1) << ". " << services[i] << "\n";
            }
        }
    }

    void deletePassword()
    {
        std::cout << "\n=== Delete Password ===\n";

        std::string service = SecureInput::getInput("Service name: ");
        if (service.empty())
        {
            std::cout << "Service name cannot be empty.\n";
            return;
        }

        std::string confirm = SecureInput::getInput("Are you sure you want to delete the password for '" + service + "'? (yes/no): ");
        if (confirm != "yes" && confirm != "y")
        {
            std::cout << "Deletion cancelled.\n";
            return;
        }

        if (manager_.deletePassword(service))
        {
            std::cout << "Password deleted successfully!\n";
        }
        else
        {
            std::cout << "Password not found for service: " << service << "\n";
        }
    }
};

int main()
{
    try
    {
        PasswordManagerApp app;
        app.run();
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << "Fatal error: " << e.what() << std::endl;
        return 1;
    }
}