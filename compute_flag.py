REAL_A_POOL = [10, 0xD5, 33, 44, 55, 0xDA, 66, 77, 0xC8, 88, 99, 0xCB]
REAL_A_MAP = [1, 5, 8, 11]
REAL_B_POOL = [1, 0x7D, 2, 3, 0xDA, 4, 0x0B, 5, 0x12, 6, 0x77]
REAL_B_MAP = [1, 4, 6, 8, 10]
XOR_SPLIT_BYTE = 0x2A


def deobf_part_a():
    return bytes([((REAL_A_POOL[i] ^ 0xAA) - 0x13) & 0xFF for i in REAL_A_MAP])


def deobf_part_b():
    return bytes([((((REAL_B_POOL[i] ^ 0x5A) - 7) & 0xFF) * 171) & 0xFF for i in REAL_B_MAP])


def xor_key(data, key):
    return bytes([byte ^ key[i % len(key)] for i, byte in enumerate(data)])


def base36_encode(data):
    n = 0
    for b in data:
        n = n * 256 + b
    if n == 0:
        return '0'
    alphabet = '0123456789abcdefghijklmnopqrstuvwxyz'
    digits = []
    while n:
        digits.append(alphabet[n % 36])
        n //= 36
    return ''.join(reversed(digits))


plaintext = b'ADWA{th3_l10n_d3f3at3d_th3_r0m4n}'
key = deobf_part_a() + bytes([b ^ XOR_SPLIT_BYTE for b in deobf_part_b()])
ciphertext = xor_key(plaintext, key)
print(base36_encode(ciphertext))
print('KEY=' + key.decode('latin1'))
print('LEN=' + str(len(ciphertext)))
