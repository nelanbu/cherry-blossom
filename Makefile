# Cherry Blossom Password Manager Makefile

# Compiler and flags
CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2 -g
LDFLAGS = -lssl -lcrypto

# Directories
SRCDIR = src
OBJDIR = obj
BINDIR = .

# Source files
SOURCES = $(wildcard $(SRCDIR)/*.cpp)
OBJECTS = $(SOURCES:$(SRCDIR)/%.cpp=$(OBJDIR)/%.o)

# Target executable
TARGET = $(BINDIR)/cherry-blossom

# Default target
all: $(TARGET)

# Create object directory if it doesn't exist
$(OBJDIR):
	mkdir -p $(OBJDIR)

# Compile source files to object files
$(OBJDIR)/%.o: $(SRCDIR)/%.cpp | $(OBJDIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Link object files to create executable
$(TARGET): $(OBJECTS)
	$(CXX) $(OBJECTS) -o $@ $(LDFLAGS)

# Debug build with additional debugging symbols
debug: CXXFLAGS += -DDEBUG -O0
debug: $(TARGET)

# Release build with optimizations
release: CXXFLAGS += -DNDEBUG -O3
release: clean $(TARGET)

# Clean build artifacts
clean:
	rm -rf $(OBJDIR)
	rm -f $(TARGET)
	rm -f passwords.db

# Install dependencies (Ubuntu/Debian)
install-deps:
	sudo apt-get update
	sudo apt-get install -y build-essential libssl-dev

# Install dependencies (macOS with Homebrew)
install-deps-mac:
	brew install openssl
	export LDFLAGS="-L/usr/local/opt/openssl/lib"
	export CPPFLAGS="-I/usr/local/opt/openssl/include"

# Run the application
run: $(TARGET)
	./$(TARGET)

# Check for memory leaks with valgrind
memcheck: $(TARGET)
	valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes ./$(TARGET)

# Static analysis with cppcheck
analyze:
	cppcheck --enable=all --std=c++17 $(SRCDIR)/

# Format code with clang-format
format:
	find $(SRCDIR) -name "*.cpp" -o -name "*.h" | xargs clang-format -i

# Show help
help:
	@echo "Cherry Blossom Password Manager Build System"
	@echo ""
	@echo "Available targets:"
	@echo "  all          - Build the application (default)"
	@echo "  debug        - Build with debug symbols"
	@echo "  release      - Build optimized release version"
	@echo "  clean        - Remove build artifacts and database"
	@echo "  run          - Build and run the application"
	@echo "  install-deps - Install dependencies (Ubuntu/Debian)"
	@echo "  install-deps-mac - Install dependencies (macOS)"
	@echo "  memcheck     - Run with valgrind memory checker"
	@echo "  analyze      - Run static analysis with cppcheck"
	@echo "  format       - Format code with clang-format"
	@echo "  help         - Show this help message"

# Phony targets
.PHONY: all debug release clean install-deps install-deps-mac run memcheck analyze format help 