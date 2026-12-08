"""Conservative class/method correspondence using public vanilla mappings."""
__author__ = "Velobounce"
import collections, csv, pathlib, re

def load_reference(root):
    with (root/'classes.csv').open(encoding='utf-8-sig',newline='') as f:
        rows=list(csv.DictReader(f))
    vanilla_classes={r['混淆的']:r['Searge'] for r in rows if r['混淆的'] and r['Searge']}
    methods={}
    with (root/'methods.csv').open(encoding='utf-8-sig',newline='') as f:
        for r in csv.DictReader(f):
            if r['kind']!='method' or not r['descriptor']:continue
            original=r['混淆的'].split('(',1)[0]
            name=(r['Spigot'] or r['Searge']).split('(',1)[0]
            if not original or not name or original.startswith('<'):continue
            key=(r['owner_obf'],original,r['descriptor'])
            if key in methods and methods[key]!=name:methods[key]=None
            elif key not in methods:methods[key]=name
    return vanilla_classes,methods

def identify(vanilla,target,names,method_names):
    def index(classes):
        result=collections.defaultdict(set)
        for owner,c in classes.items():
            for m in c['methods']:
                h=m.get('normalized_sha256')
                if h:result[h].add(owner)
        return result
    vi,ti=index(vanilla),index(target); votes=collections.Counter()
    for h in vi.keys() & ti.keys():
        if len(vi[h])==len(ti[h])==1:
            v=next(iter(vi[h]));t=next(iter(ti[h]))
            if v in names:votes[v,t]+=1
    forward=collections.defaultdict(list);backward=collections.defaultdict(list)
    for (v,t),n in votes.items():forward[v].append((n,t));backward[t].append((n,v))
    for table in (forward,backward):
        for entries in table.values():entries.sort(key=lambda x:(-x[0],x[1]))
    def strong(ranking):
        return ranking and ranking[0][0]>=3 and (len(ranking)==1 or ranking[0][0]>=2*ranking[1][0])
    matches=[]; candidates=[]
    for v,ranked in forward.items():
        score,t=ranked[0];reverse=backward[t]
        ok=strong(ranked) and strong(reverse) and reverse[0][1]==v
        item={'reference_class':v,'named':names[v],'target_class':t,'matching_unique_methods':score,
              'next_reference_score':ranked[1][0] if len(ranked)>1 else 0,
              'next_target_score':reverse[1][0] if len(reverse)>1 else 0,
              'status':'evidencia_forte' if ok else 'revisao'}
        (matches if ok else candidates).append(item)
    # Never assign two human-readable class names to one target or vice versa.
    counts=collections.Counter(x['named'] for x in matches)
    candidates.extend(dict(x,status='revisao_nome_duplicado') for x in matches if counts[x['named']]>1)
    matches=[x for x in matches if counts[x['named']]==1]
    target_to_named={x['target_class']:x['named'] for x in matches}
    def remap(desc):return re.sub(r'L([^;]+);',lambda m:'L'+target_to_named.get(m.group(1),m.group(1))+';',desc)
    result=[]
    for c in matches:
        vc=vanilla[c['reference_class']];tc=target[c['target_class']]
        vm=collections.defaultdict(list);tm=collections.defaultdict(list)
        for m in vc['methods']:
            if m.get('normalized_sha256'):vm[m['normalized_sha256']].append(m)
        for m in tc['methods']:
            if m.get('normalized_sha256'):tm[m['normalized_sha256']].append(m)
        method_matches=[]
        for h,vs in vm.items():
            ts=tm.get(h,[])
            if len(vs)!=1 or len(ts)!=1:continue
            v,t=vs[0],ts[0]
            if v['name'].startswith('<') or t['name'].startswith('<'):continue
            name=method_names.get((c['reference_class'],v['name'],v['descriptor']))
            if not name:continue
            method_matches.append({'named':name,'target':t['name'],'descriptor':remap(t['descriptor']),
                                   'target_descriptor':t['descriptor'],'reference':v['name'],
                                   'evidence':'bytecode_normalizado_idêntico'})
        counts=collections.Counter((m['named'],m['descriptor']) for m in method_matches)
        c['methods']=[m for m in method_matches if counts[m['named'],m['descriptor']]==1]
        result.append(c)
    return {'classes':sorted(result,key=lambda x:x['named']),'candidates':sorted(candidates,key=lambda x:(-x['matching_unique_methods'],x['named'])),
            'method_count':sum(len(c['methods']) for c in result),
            'methodology':'Ao menos 3 impressões normalizadas únicas, melhor candidato recíproco e vantagem mínima de 2x; métodos exigem impressão única em ambas as classes.'}


