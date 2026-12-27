import re
tbs = []
for line in open('exec.log'):
    m = re.search(r'\[([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/', line)
    if m:
        tbs.append((int(m.group(2), 16), int(m.group(3), 16)))
ko = [(pc, sz) for pc, sz in tbs if 0x10000000 <= pc < 0x20000000]
base = ko[0][0] - 0x21d54
for pc, sz in ko:
    f = pc - base
    if 0x22f70 <= f <= 0x23040:
        print('%06x +%x' % (f, sz))
