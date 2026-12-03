# Caesar Cipher Encryption
def encrypt(text, shift):
    result = ""
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result

# Caesar Cipher Decryption
def decrypt(text, shift):
    return encrypt(text, -shift)

# Demo
text = "INFORMATIONSECURITY"
shift = 3

encrypted = encrypt(text, shift)
decrypted = decrypt(encrypted, shift)

print("Original Text:", text)
print("Encrypted Text:", encrypted)
print("Decrypted Text:", decrypted)
