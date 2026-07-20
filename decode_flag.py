alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
rev = {alphabet[i]: i for i in range(len(alphabet))}

def b85_decode(s):
    out = bytearray()
    chunk = []
    for ch in s.encode():
        chunk.append(rev[ch])
        if len(chunk) == 5:
            v = 0
            for d in chunk:
                v = v*85 + d
            out.extend([(v>>24)&0xFF, (v>>16)&0xFF, (v>>8)&0xFF, v&0xFF])
            chunk = []
    if chunk:
        pad = 5 - len(chunk)
        chunk += [84]*pad
        v = 0
        for d in chunk:
            v = v*85 + d
        bytes4 = [(v>>24)&0xFF, (v>>16)&0xFF, (v>>8)&0xFF, v&0xFF]
        out.extend(bytes4[:4-pad])
    return bytes(out)


def xor_key(data, key):
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

encoded = "4GkC%G%_M)8!dT!ClD%pAbB(}ax4=)Cw&k!dN^<|H2"
key = b"LIONOFJUDAH"
print(xor_key(b85_decode(encoded), key).decode())
