import tkinter as tk
from tkinter import messagebox

# XOR Encryption Function
def encrypt():
    plaintext = plaintext_entry.get()
    key = key_entry.get()

    if not plaintext or not key:
        messagebox.showerror("Error", "Please enter plaintext and key")
        return

    cipher = ""

    for i in range(len(plaintext)):
        cipher += chr(
            ord(plaintext[i]) ^
            ord(key[i % len(key)])
        )

    ciphertext_entry.delete(0, tk.END)
    ciphertext_entry.insert(0, cipher.encode().hex())


def decrypt():
    ciphertext_hex = ciphertext_entry.get()
    key = key_entry.get()

    if not ciphertext_hex or not key:
        messagebox.showerror("Error", "Please enter ciphertext and key")
        return

    try:
        ciphertext = bytes.fromhex(ciphertext_hex).decode()

        plaintext = ""

        for i in range(len(ciphertext)):
            plaintext += chr(
                ord(ciphertext[i]) ^
                ord(key[i % len(key)])
            )

        decrypted_entry.delete(0, tk.END)
        decrypted_entry.insert(0, plaintext)

    except:
        messagebox.showerror("Error", "Invalid Ciphertext")


root = tk.Tk()
root.title("LFSR Stream Cipher System")
root.geometry("600x350")

title = tk.Label(
    root,
    text="Secure Messaging System",
    font=("Arial", 16, "bold")
)
title.pack(pady=10)

tk.Label(root, text="Secret Key").pack()
key_entry = tk.Entry(root, width=50)
key_entry.pack()

tk.Label(root, text="Plaintext Message").pack()
plaintext_entry = tk.Entry(root, width=50)
plaintext_entry.pack()

tk.Button(
    root,
    text="Encrypt",
    command=encrypt
).pack(pady=10)

tk.Label(root, text="Ciphertext (Hex)").pack()
ciphertext_entry = tk.Entry(root, width=70)
ciphertext_entry.pack()

tk.Button(
    root,
    text="Decrypt",
    command=decrypt
).pack(pady=10)

tk.Label(root, text="Decrypted Message").pack()
decrypted_entry = tk.Entry(root, width=50)
decrypted_entry.pack()

root.mainloop()