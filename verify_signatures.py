#!/usr/bin/env python3

import os
from myDSA import DSA

FILES_PATH='files'
PUBLICKEY_FILENAME='public'
SIGNATURES_FILENAME='signatures'

def main():
    dsa = DSA()
    dsa.read_publickey(PUBLICKEY_FILENAME)
    filenames, signatures = read_signatures(SIGNATURES_FILENAME)

    for filename, signature in zip(filenames, signatures):
        with open(os.path.join(FILES_PATH, filename), "rb") as f:
            data = f.read()
            if dsa.verify(data, signature):
                print(f'[{filename}]: Valid signature.')
            else:
                print(f'[{filename}]: Invalid signature.')
    
    data1 = (open(os.path.join(FILES_PATH, filenames[2]), "rb")).read()
    data2 = (open(os.path.join(FILES_PATH, filenames[4]), "rb")).read()

    dsa.calculate_privatekey(signatures[2], signatures[4], data1, data2)
    sig = dsa.sign(data1)
    if dsa.verify(data1, sig):
        print(f'Forged signature for {filenames[2]} is valid.')
    else:
        print(f'Forged signature for {filenames[2]} is invalid.') 

def read_signatures(filename):
    filenames = []
    signatures = []
    with open(filename, "rt") as f:
        lines = f.readlines()
    for filename, signature in zip(lines[0::2], lines[1::2]):
        filenames.append(filename.rstrip())
        signatures.append(int(signature.rstrip(), 16))

    return filenames, signatures

if __name__ == '__main__':
    main()
