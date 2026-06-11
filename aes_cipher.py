from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

key = b'1234567890123456'

def encrypt_file(input_file, output_file):

    cipher = AES.new(key, AES.MODE_ECB)

    with open(input_file, 'rb') as f:
        data = f.read()

    encrypted = cipher.encrypt(
        pad(data, AES.block_size)
    )

    with open(output_file, 'wb') as f:
        f.write(encrypted)


def decrypt_file(input_file, output_file):

    cipher = AES.new(key, AES.MODE_ECB)

    with open(input_file, 'rb') as f:
        encrypted = f.read()

    decrypted = unpad(
        cipher.decrypt(encrypted),
        AES.block_size
    )

    with open(output_file, 'wb') as f:
        f.write(decrypted)


if __name__ == "__main__":

    encrypt_file("test.txt", "encrypted.bin")

    decrypt_file("encrypted.bin", "decrypted.txt")

    print("AES Encryption Complete")