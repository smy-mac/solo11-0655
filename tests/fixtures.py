GOLD = bytes.fromhex(
    '41434c31020004000c000000360000000005616c69636503036469611c00ffff000400'
    '00030100010001030100020001050102010101070103010a0000000001000100010001'
    '040001000000040001000100f8291586')
TEXT = (b'["subjects",["alice","alidia"]]\n'
        b'["object",null,0,[[0,0,3,1],[0,1,3,3],[0,1,5,4],[1,1,7,8]]]\n'
        b'["object",0,0,[[0,1,0,1]]]\n'
        b'["object",1,0,[]]\n'
        b'["object",1,1,[]]\n')


def oracle(objects, target, mask, token):
    """Trace ancestral eligibility backward, then scan separately for each bit."""
    entries = []
    distance = 0
    node = target
    while node is not None:
        parent, shield, rules = objects[node]
        for index, (subject, effect, flags, rights) in enumerate(rules):
            if distance == 0:
                inherited_flags = flags
            elif flags in (3, 7):
                inherited_flags = 3
            elif distance == 1 and flags in (1, 5):
                inherited_flags = 0
            else:
                continue
            entries.append([subject, effect, inherited_flags, rights, [node, index]])
        if shield:
            break
        distance += 1
        node = parent
    bits = []
    allow = deny = 0
    for bit in range(6):
        weight = 2 ** bit
        if not mask & weight:
            continue
        match = next((entry for entry in entries
                      if entry[0] in token and entry[2] not in (5, 7) and entry[3] & weight), None)
        if match is not None and match[1] == 1:
            allow += weight
        else:
            deny += weight
        bits.append([bit, match[1] if match else 0, match[4] if match else None])
    return entries, {'allowed': allow, 'denied': deny, 'bits': bits}
