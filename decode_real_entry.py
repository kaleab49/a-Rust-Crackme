REAL_A_POOL = [10, 0xD5, 33, 44, 55, 0xDA, 66, 77, 0xC8, 88, 99, 0xCB]
REAL_A_MAP = [1, 5, 8, 11]
REAL_B_POOL = [1, 0x7D, 2, 3, 0xDA, 4, 0x0B, 5, 0x12, 6, 0x77]
REAL_B_MAP = [1, 4, 6, 8, 10]
XOR_SPLIT_BYTE = 0x2A


def deobf_part_a():
    return bytes([((REAL_A_POOL[i] ^ 0xAA) - 0x13) & 0xFF for i in REAL_A_MAP])


def deobf_part_b():
    return bytes([((((REAL_B_POOL[i] ^ 0x5A) - 7) & 0xFF) * 171) & 0xFF for i in REAL_B_MAP])


def base36_decode(input_str, out_len):
    num = []
    for c in input_str:
        digit = int(c, 36)
        carry = digit
        for i in range(len(num)):
            v = num[i] * 36 + carry
            num[i] = v & 0xFF
            carry = v >> 8
        while carry:
            num.append(carry & 0xFF)
            carry >>= 8
    while len(num) < out_len:
        num.append(0)
    num = list(reversed(num))
    if len(num) > out_len:
        num = num[len(num) - out_len:]
    return bytes(num)


def xor_key(data, key):
    return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])


if __name__ == '__main__':
    part_a = deobf_part_a()
    part_b = deobf_part_b()
    key = part_a + bytes([b ^ XOR_SPLIT_BYTE for b in part_b])
    encoded = '2b9u0utfb1l2tx045155atb4ph6odiaeo0z0e1xuan423aufrjp'
    decoded = base36_decode(encoded, 33)
    plain = xor_key(decoded, key)
    print('KEY=' + key.decode('latin1'))
    print('PLAINTEXT=' + plain.decode('latin1', 'replace'))
    print('HEXDUMP=' + plain.hex())
