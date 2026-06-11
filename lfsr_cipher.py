class LFSR:
    def __init__(self, seed):
        self.state = [int(bit) for bit in seed]

    def generate_bit(self):
        feedback = self.state[0] ^ self.state[2]
        output = self.state[-1]

        self.state = [feedback] + self.state[:-1]

        return output

    def generate_keystream(self, length):
        return [self.generate_bit() for _ in range(length)]


def text_to_bits(text):
    bits = ''.join(format(ord(c), '08b') for c in text)
    return [int(bit) for bit in bits]


def bits_to_text(bits):
    chars = []

    for i in range(0, len(bits), 8):
        byte = bits[i:i+8]
        chars.append(chr(int(''.join(map(str, byte)), 2)))

    return ''.join(chars)


def encrypt(plaintext, seed):
    plaintext_bits = text_to_bits(plaintext)

    lfsr = LFSR(seed)
    keystream = lfsr.generate_keystream(len(plaintext_bits))

    cipher_bits = [
        p ^ k for p, k in zip(plaintext_bits, keystream)
    ]

    return cipher_bits


def decrypt(cipher_bits, seed):
    lfsr = LFSR(seed)

    keystream = lfsr.generate_keystream(len(cipher_bits))

    plaintext_bits = [
        c ^ k for c, k in zip(cipher_bits, keystream)
    ]

    return bits_to_text(plaintext_bits)


if __name__ == "__main__":

    seed = "1101011"

    message = "CONFIDENTIAL DATA"

    encrypted = encrypt(message, seed)

    print("Encrypted:")
    print(encrypted)

    decrypted = decrypt(encrypted, seed)

    print("\nDecrypted:")
    print(decrypted)