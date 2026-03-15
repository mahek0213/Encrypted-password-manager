import hashlib
import secrets
import string
import os
import json
from cryptography.fernet import Fernet

print("Password Manager Initialized")

# Generate/load encryption key
KEY_FILE = "secret.key"
DATA_FILE = "passwords.json"

def load_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    else:
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        return key

key = load_key()
cipher = Fernet(key)

# Hashing password with salt
def hash_with_salt(password):
    salt = secrets.token_hex(16)
    salted_password = salt + password
    hashed = hashlib.sha256(salted_password.encode()).hexdigest()
    return salt, hashed

# Password validation
def validate_password(password):
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not any(char.isdigit() for char in password):
        return "Password must contain at least one number."
    if not any(char.isupper() for char in password):
        return "Password must contain at least one uppercase letter."
    if not any(char.islower() for char in password):
        return "Password must contain at least one lowercase letter."
    if not any(char in string.punctuation for char in password):
        return "Password must contain at least one special character."
    return None

# Password strength checker
def check_strength(password):
    score = 0
    if len(password) >= 8: score += 1
    if any(char.isdigit() for char in password): score +=1
    if any(char.isupper() for char in password): score +=1
    if any(char.islower() for char in password): score +=1
    if any(char in string.punctuation for char in password): score += 1
    if score <= 2:
        return "Weak"
    elif score == 3:
        return "Moderate"
    else:
        return "Strong"

# Password generator
def generate_password(length=12):
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(characters) for _ in range(length))

# Encrypt and decrypt
def encrypt_password(password):
    return cipher.encrypt(password.encode()).decode()

def decrypt_password(encrypted_password):
    return cipher.decrypt(encrypted_password.encode()).decode()

# Save to file
def save_to_file(entry):
    data = []
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r") as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                pass
    data.append(entry)
    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=4)
    print("Credentials saved to file.")

# Load from file
def load_passwords():
    if not os.path.exists(DATA_FILE):
        print("No saved passwords found.")
        return
    with open(DATA_FILE, "r") as f:
        try:
            data = json.load(f)
            print("\nSaved Credentials:")
            for entry in data:
                username = entry['username']
                encrypted = entry['encrypted_password']
                decrypted = decrypt_password(encrypted)
                print(f"Username: {username} | Password: {decrypted}")
        except json.JSONDecodeError:
            print("File is empty or corrupted.")

# Main program
def main():
    while True:
        print("\n--- Password Manager Menu ---")
        print("1. Save a password")
        print("2. Generate a strong password")
        print("3. Show saved passwords")
        print("4. Exit")
        choice = input("Enter your choice: ")

        if choice == "1":
            username = input("Enter username: ")
            password = input("Enter password: ")
            validation_message = validate_password(password)
            if validation_message:
                print(f"Validation failed: {validation_message}")
            else:
                print(f"Password Strength: {check_strength(password)}")
                salt, hashed_password = hash_with_salt(password)
                encrypted_password = encrypt_password(password)
                entry = {
                    "username": username,
                    "salt": salt,
                    "hashed_password": hashed_password,
                    "encrypted_password": encrypted_password
                }
                save_to_file(entry)

        elif choice == "2":
            length = int(input("Enter the desired password length: "))
            print(f"Generated Password: {generate_password(length)}")

        elif choice == "3":
            load_passwords()

        elif choice == "4":
            print("Exiting Password Manager.")
            break
        else:
            print("Invalid choice. Try again.")

if __name__ == "__main__":
    main()
