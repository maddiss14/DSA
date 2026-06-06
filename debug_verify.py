#!/usr/bin/env python3

from myDSA import DSA
import os, hashlib

FILES_PATH='files'
PUBLICKEY_FILENAME='public'
SIGNATURES_FILENAME='signatures'


def main():
    dsa = DSA()
    dsa.read_publickey(PUBLICKEY_FILENAME)

    filenames = []
    signatures = []
    with open(SIGNATURES_FILENAME, 'rt') as f:
        lines = f.readlines()
    for filename, signature in zip(lines[0::2], lines[1::2]):
        filenames.append(filename.rstrip())
        signatures.append(int(signature.rstrip(), 16))

    for filename, signature in zip(filenames, signatures):
        print('---', filename, '---')
        r = signature >> 160
        mask = int.from_bytes(b'\xff' * 20, 'big')
        s = signature & mask
        print('r raw:', r)
        print('s raw:', s)
        r_mod = r % dsa.q
        print('r % q:', r_mod)
        with open(os.path.join(FILES_PATH, filename), 'rb') as f:
            data = f.read()
        digest = hashlib.sha1(data).digest()
        h = int.from_bytes(digest, 'big')
        print('h:', h)
        print('h % q:', h % dsa.q)
        print('q:', dsa.q)
        if not (0 < r_mod < dsa.q) or not (0 < s < dsa.q):
            print('Invalid r/s range')
        try:
            w = pow(s, -1, dsa.q)
        except ValueError as e:
            print('No modular inverse for s:', e)
            continue
        print('w:', w)
        u1 = (h * w) % dsa.q
        u2 = (r_mod * w) % dsa.q
        print('u1:', u1)
        print('u2:', u2)
        t = (pow(dsa.alpha, u1, dsa.p) * pow(dsa.beta, u2, dsa.p)) % dsa.p
        v = t % dsa.q
        print('t:', t)
        print('v:', v)

if __name__ == '__main__':
    main()
