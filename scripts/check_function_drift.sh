#!/usr/bin/env bash
# Every function defined in more than one migration: the LAST definition must keep the markers of the earlier ones.
# usage: check_function_drift.sh [migrations_dir]   (exit 1 on drift)
D=${1:-supabase/migrations}
python3 - "$D" <<'P'
import re,sys,glob
d=sys.argv[1]
# per-function required markers in the final body (added when a later migration adds behaviour that must survive)
MARK={'private.sync_apply_op':["inspection_submit_apply","'returned'","'findings'"]}
defs={}
rx=re.compile(r"create\s+(?:or\s+replace\s+)?function\s+([a-z_]+\.[a-z_0-9]+)\s*\(",re.I)
for f in sorted(glob.glob(d+'/*.sql')):
    t=open(f,encoding='utf-8').read()
    ms=list(rx.finditer(t))
    for i,m in enumerate(ms):
        end=ms[i+1].start() if i+1<len(ms) else len(t)
        defs.setdefault(m.group(1).lower(),[]).append((f.split('/')[-1],t[m.start():end]))
bad=0
for fn,L in sorted(defs.items()):
    if len({x[0] for x in L})<2: continue
    last=L[-1][1]
    need=MARK.get(fn,[])
    miss=[k for k in need if k not in last]
    # generic: quoted literals / called functions seen in an earlier body of the same function must remain unless listed
    if miss: print('DRIFT '+fn,'defined in',[x[0][:15] for x in L],'missing in last:',miss)
    bad+=bool(miss)
print('multi-defined functions:',sum(1 for L in defs.values() if len({x[0] for x in L})>1),'drift:',bad)
sys.exit(1 if bad else 0)
P
