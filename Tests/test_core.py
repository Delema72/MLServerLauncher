#!/usr/bin/env python3
import json, os, random, struct, subprocess, sys, tempfile

cli = sys.argv[1]
def p32(b, off, v): struct.pack_into('<I', b, off, v)
def p64(b, off, v): struct.pack_into('<Q', b, off, v)
def fixture():
    b = bytearray(0x600)
    p32(b, 0, 0xfeedfacf); p32(b, 4, 0x100000c); p32(b, 8, 0); p32(b, 12, 6)
    p32(b, 16, 5); p32(b, 20, 320)
    a = 32
    p32(b, a, 0x19); p32(b, a + 4, 232); b[a + 8:a + 14] = b'__TEXT'
    p64(b, a + 24, 0x100000000); p64(b, a + 32, 0x1000); p64(b, a + 40, 0)
    p64(b, a + 48, len(b)); p32(b, a + 56, 5); p32(b, a + 60, 5); p32(b, a + 64, 2)
    s = a + 72
    b[s:s + 6] = b'__text'; b[s + 16:s + 22] = b'__TEXT'
    p64(b, s + 32, 0x100000400); p64(b, s + 40, 16); p32(b, s + 48, 0x400); p32(b, s + 64, 0x80000400)
    s += 80
    b[s:s + 9] = b'__cstring'; b[s + 16:s + 22] = b'__TEXT'
    p64(b, s + 32, 0x100000500); p64(b, s + 40, 16); p32(b, s + 48, 0x500)
    a += 232
    p32(b, a, 2); p32(b, a + 4, 24); p32(b, a + 8, 0x580); p32(b, a + 12, 2); p32(b, a + 16, 0x5a0); p32(b, a + 20, 16)
    a += 24
    p32(b, a, 0x26); p32(b, a + 4, 16); p32(b, a + 8, 0x540); p32(b, a + 12, 4)
    a += 16
    p32(b, a, 0x1b); p32(b, a + 4, 24); b[a + 8:a + 24] = bytes(range(16))
    a += 24
    p32(b, a, 0x2c); p32(b, a + 4, 24); p32(b, a + 8, 0x400); p32(b, a + 12, 0x10); p32(b, a + 16, 0)
    b[0x400:0x410] = bytes.fromhex('000080d2c0035fd6010080d2c0035fd6')
    b[0x500:0x50c] = b'Hello MachO\0'
    b[0x540:0x544] = bytes([0x80, 0x08, 0x08, 0])
    p32(b, 0x580, 1); b[0x584] = 0x0f; p64(b, 0x588, 0x100000400)
    p32(b, 0x590, 8); b[0x594] = 0x0f; p64(b, 0x598, 0x100000408)
    b[0x5a0:0x5af] = b'\0_first\0_second'
    return b

def analyze(data):
    with tempfile.NamedTemporaryFile() as f:
        f.write(data); f.flush()
        p = subprocess.run([cli, f.name], capture_output=True, check=True, text=True)
        return json.loads(p.stdout)

thin = fixture(); r = analyze(thin)
assert r['arch'] == 'arm64' and r['imageBase'] == 0x100000000
assert r['uuid'] == '00010203-0405-0607-0809-0A0B0C0D0E0F'
assert [x['address'] for x in r['functions']] == [0x100000400, 0x100000408]
assert [x['name'] for x in r['functions']] == ['_first', '_second']
assert [x['size'] for x in r['functions']] == [8, 8]
assert r['functions'][0]['fileOffset'] == 0x400
assert r['strings'][0]['text'] == 'Hello MachO'
fat = bytearray(0x1000) + thin
struct.pack_into('>II', fat, 0, 0xcafebabe, 1)
struct.pack_into('>IIIII', fat, 8, 0x100000c, 0, 0x1000, len(thin), 12)
r = analyze(fat)
assert r['sliceOffset'] == 0x1000 and r['functions'][0]['fileOffset'] == 0x1400
# A declared encrypted range must be reported for the caller to block decoding.
encrypted = fixture(); p32(encrypted, 32 + 232 + 24 + 16 + 24 + 16, 1)
r = analyze(encrypted); assert r['cryptId'] == 1 and r['cryptOffset'] == 0x400
assert 'error' in analyze(b'')
assert 'error' in analyze(bytes(32))
bad = fixture(); p32(bad, 32 + 4, 0xffffffff); assert 'error' in analyze(bad)
bad = fixture(); p32(bad, 32 + 72 + 48, 0xfffffffe); assert 'error' in analyze(bad)
# Every truncation must be rejected cleanly or parsed without reading outside its buffer.
for end in range(0, len(thin), 17):
    assert isinstance(analyze(thin[:end]), dict)
rng = random.Random(7)
for _ in range(200):
    bad = bytearray(thin)
    for _ in range(rng.randrange(1, 8)):
        pos = rng.randrange(0, len(bad)); bad[pos] = rng.randrange(256)
    assert isinstance(analyze(bad), dict)
print('PASS: thin/fat, addresses, symbols, strings, encryption, truncation and 200 mutation cases')
