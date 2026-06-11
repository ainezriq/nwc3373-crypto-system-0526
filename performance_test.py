import time

from aes_cipher import encrypt_file, decrypt_file


files = [
    "test_1kb.txt",
    "test_100kb.txt",
    "test_1mb.txt"
]

print("-" * 60)
print("AES PERFORMANCE TEST")
print("-" * 60)

for file in files:

    start = time.perf_counter()

    encrypt_file(file, "temp.enc")

    enc_time = time.perf_counter() - start

    start = time.perf_counter()

    decrypt_file("temp.enc", "temp.txt")

    dec_time = time.perf_counter() - start

    print(
        f"{file:<15}"
        f" Encrypt: {enc_time:.6f}s"
        f" Decrypt: {dec_time:.6f}s"
    )