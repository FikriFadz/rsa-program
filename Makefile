# Compiler and flags
CC = gcc
CFLAGS = -Wall -I./include
LIBS = -lgmp -lssl -lcrypto

# Directories
SRC_DIR = src
INC_DIR = include
BUILD_DIR = build

# Target executable
TARGET = rsa_program

# Source files
SRCS = $(SRC_DIR)/main.c $(SRC_DIR)/rsa.c
OBJS = $(BUILD_DIR)/main.o $(BUILD_DIR)/rsa.o

# Default target
all: $(BUILD_DIR) $(TARGET)

# Create build directory if it doesn't exist
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Link object files to create executable
$(TARGET): $(OBJS)
	$(CC) -o $@ $^ $(LIBS)

# Compile main.c
$(BUILD_DIR)/main.o: $(SRC_DIR)/main.c $(INC_DIR)/rsa.h
	$(CC) $(CFLAGS) -c $< -o $@

# Compile rsa.c
$(BUILD_DIR)/rsa.o: $(SRC_DIR)/rsa.c $(INC_DIR)/rsa.h
	$(CC) $(CFLAGS) -c $< -o $@

# Clean build files
clean:
	rm -rf $(BUILD_DIR) $(TARGET)

# Run the program
run: $(TARGET)
	./$(TARGET)

# Phony targets
.PHONY: all clean run