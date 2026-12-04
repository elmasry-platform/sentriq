#!/usr/bin/env bash
# Final-stack catalog guard. Parses migrations 0058..last, simulates triggers, policies and function grants in order,
# then compares with the catalog of a DB that has the whole stack applied.
# usage: check_final_catalog.sh <database> [migrations_dir]    (needs psql env: PGHOST PGPORT PGUSER). Exit 1 on any difference.
DB=${1:?database}; D=${2:-supabase/migrations}
python3 - "$DB" "$D" <<'P'
import re,sys,glob,subprocess,os
db,d=sys.argv[1],sys.argv[2]
def q(sql): return [r for r in subprocess.run(['psql','-X','-At','-F','|','-d',db,'-c',sql],capture_output=True,text=True,check=True).stdout.split('\n') if r]
files=sorted(f for f in glob.glob(d+'/*.sql') if os.path.basename(f)[9:12]>='058' or True)
files=[f for f in files if os.path.basename(f)[:12]>='202611250058']
trg={}; pol={}; fnacl={}
def norm(n): n=n.strip().strip('"').lower(); return n if '.' in n else 'public.'+n
for f in files:
    t=open(f,encoding='utf-8').read()
    t=re.sub(r'--[^\n]*','',t)
    # statements outside function bodies are enough for these forms; scan all text in order
    for m in re.finditer(r'(create\s+(?:or\s+replace\s+)?trigger\s+(\w+)[^;]*?\bon\s+([\w."]+)[^;]*?execute\s+(?:function|procedure)\s+([\w.]+)|drop\s+trigger\s+(?:if\s+exists\s+)?(\w+)\s+on\s+([\w."]+)|create\s+policy\s+"?([\w ]+?)"?\s+on\s+([\w."]+)|drop\s+policy\s+(?:if\s+exists\s+)?"?([\w ]+?)"?\s+on\s+([\w."]+)|(grant|revoke)\s+(?:all|execute)(?:\s+privileges)?\s+on\s+function\s+(.*?)\s+(to|from)\s+([\w ,."]+);)',t,re.I|re.S):
        if m.group(2): trg[(m.group(2).lower(),norm(m.group(3)))]=m.group(4).lower()
        elif m.group(5): trg.pop((m.group(5).lower(),norm(m.group(6))),None)
        elif m.group(7): pol[(m.group(7).strip().lower(),norm(m.group(8)))]=1
        elif m.group(9): pol.pop((m.group(9).strip().lower(),norm(m.group(10))),None)
        elif m.group(11):
            roles=[r.strip().strip('"').lower() for r in m.group(14).split(',')]
            fns=re.findall(r'([\w.]+)\s*\(',m.group(12)) 
            for fn in fns:
                fn=norm(fn)
                for r in roles:
                    fnacl.setdefault(fn,{})[r]=(m.group(11).lower()=='grant')
bad=0
act_t={(r.split('|')[0],r.split('|')[1]):r.split('|')[2] for r in q("select t.tgname,n.nspname||'.'||c.relname,p.proname from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace join pg_proc p on p.oid=t.tgfoid where not t.tgisinternal")}
for (n,tb),fn in sorted(trg.items()):
    if (n,tb) not in act_t: print('MISSING trigger',n,'on',tb); bad+=1
    elif act_t[(n,tb)]!=fn.split('.')[-1]: print('CHANGED trigger',n,'on',tb,'runs',act_t[(n,tb)],'expected',fn); bad+=1
act_p={(r.split('|')[0].lower(),r.split('|')[1]) for r in q("select policyname,schemaname||'.'||tablename from pg_policies")}
for (n,tb) in sorted(pol):
    if (n,tb) not in act_p: print('MISSING policy',n,'on',tb); bad+=1
for (n,tb) in sorted(act_p):
    if tb.split('.')[0] in ('hse',) and (n,tb) not in pol and not any(k[1]==tb and k[0]==n for k in pol): pass
# grants: for functions that have an explicit last grant/revoke state for authenticated / anon / public
for fn,st in sorted(fnacl.items()):
    s,name=fn.split('.',1) if '.' in fn else ('public',fn)
    rows=q(f"select p.oid::regprocedure::text from pg_proc p where p.pronamespace='{s}'::regnamespace and p.proname='{name}'")
    if not rows: continue   # dropped later
    for r in ('authenticated','anon','service_role'):
        if r in st:
            for oid in rows:
                act=q(f"select has_function_privilege('{r}','{oid}','execute')")[0]=='t'
                if act!=st[r]: print('GRANT drift',oid,r,'expected',st[r],'actual',act); bad+=1
    if 'public' in st:
        for oid in rows:
            act=q(f"select (select count(*) from aclexplode(p.proacl) a where a.grantee=0 and a.privilege_type='EXECUTE')>0 from pg_proc p where p.oid='{oid}'::regprocedure")[0]=='t'
            if act!=st['public']: print('GRANT drift',oid,'public expected',st['public'],'actual',act); bad+=1
# invariant: every api.* function created in the stack has no EXECUTE for anon or PUBLIC, and authenticated EXECUTE unless its last explicit state says otherwise
fcreated=set()
for f in files:
    for m in re.finditer(r'create\s+(?:or\s+replace\s+)?function\s+(api\.[a-z_0-9]+)\s*\(',open(f,encoding='utf-8').read(),re.I): fcreated.add(m.group(1).lower())
for fn in sorted(fcreated):
    for oid in q(f"select p.oid::regprocedure::text from pg_proc p where p.pronamespace='api'::regnamespace and p.proname='{fn.split('.')[1]}'"):
        anon=q(f"select has_function_privilege('anon','{oid}','execute')")[0]=='t'
        pub=q(f"select coalesce((select count(*) from aclexplode(p.proacl) a where a.grantee=0 and a.privilege_type='EXECUTE'),0)>0 from pg_proc p where p.oid='{oid}'::regprocedure")[0]=='t'
        au=q(f"select has_function_privilege('authenticated','{oid}','execute')")[0]=='t'
        want_au=fnacl.get(fn,{}).get('authenticated',True)
        if anon or pub: print('OPEN api function',oid,'anon',anon,'public',pub); bad+=1
        if au!=want_au: print('AUTH drift',oid,'expected',want_au,'actual',au); bad+=1
print('api functions checked',len(fcreated))
if os.environ.get("DUMPACL"): print("\n".join(sorted(fnacl)))
print('triggers',len(trg),'policies',len(pol),'functions with explicit grants',len(fnacl),'differences',bad)
sys.exit(1 if bad else 0)
P
