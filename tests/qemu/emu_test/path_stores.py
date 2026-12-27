import re, sys
dis, path, field = sys.argv[1], sys.argv[2], sys.argv[3]
ins = {}
for line in open(dis):
    m = re.match(r'\s*([0-9a-f]+):\t[0-9a-f]+ \t(\S+)(.*)$', line)
    if m:
        ins[int(m.group(1), 16)] = (m.group(2), m.group(3).strip())
for l in open(path):
    a = int(l, 16)
    mn, ops = ins.get(a, ('?', ''))
    if field in ops:
        print('%x %s %s' % (a, mn, ops))
