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
    def index(classes, key='normalized_sha256'):
        result=collections.defaultdict(set)
        for owner,c in classes.items():
            for m in c['methods']:
                h=m.get(key)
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
    # Supplemental candidates only: normalization does not inspect control-flow
    # targets and therefore cannot prove that removed sequences are unreachable.
    svi,sti=index(vanilla,'flow_hint_sha256'),index(target,'flow_hint_sha256')
    supplemental=collections.Counter()
    for h in svi.keys() & sti.keys():
        if len(svi[h])==len(sti[h])==1:
            v=next(iter(svi[h]));t=next(iter(sti[h]))
            if v in names:supplemental[v,t]+=1
    sf=collections.defaultdict(list);sb=collections.defaultdict(list)
    for (v,t),count in supplemental.items():sf[v].append((count,t));sb[t].append((count,v))
    for table in (sf,sb):
        for entries in table.values():entries.sort(key=lambda x:(-x[0],x[1]))
    claimed_v={x['reference_class'] for x in result};claimed_t={x['target_class'] for x in result}
    flow_candidates=[]
    for v,ranking in sf.items():
        count,t=ranking[0];reverse=sb[t]
        if v in claimed_v or t in claimed_t or not strong(ranking) or not strong(reverse) or reverse[0][1]!=v:continue
        vm=collections.defaultdict(list);tm=collections.defaultdict(list)
        for m in vanilla[v]['methods']:
            if m.get('flow_hint_sha256'):vm[m['flow_hint_sha256']].append(m)
        for m in target[t]['methods']:
            if m.get('flow_hint_sha256'):tm[m['flow_hint_sha256']].append(m)
        suggestions=[]
        for h,vs in vm.items():
            ts=tm.get(h,[])
            if len(vs)!=1 or len(ts)!=1:continue
            original,observed=vs[0],ts[0]
            if original['name'].startswith('<') or observed['name'].startswith('<'):continue
            name=method_names.get((v,original['name'],original['descriptor']))
            if name:suggestions.append({'named':name,'target':observed['name'],'target_descriptor':observed['descriptor']})
        flow_candidates.append({'reference_class':v,'named':names[v],'target_class':t,'matching_unique_methods':count,
                                'methods':suggestions,'status':'revisao_fluxo_normalizado'})
    # Identical member shapes are useful leads, but two unrelated classes can
    # share a layout; keep these apart from bytecode-backed identifications.
    def shape(desc):
        return re.sub(r'L([^;]+);',lambda m:'L'+(m.group(1) if m.group(1).startswith(('java/','javax/','org/','io/','com/')) else '?')+';',desc)
    def structure(c):
        fields=[('f',shape(x['descriptor']),x.get('access',0)&8) for x in c.get('fields',[])]
        methods=[('m',shape(x['descriptor']),x.get('access',0)&8) for x in c.get('methods',[])]
        return tuple(sorted(fields+methods))
    left=collections.defaultdict(list);right=collections.defaultdict(list)
    for v,c in vanilla.items():
        if v in names and v not in claimed_v and len(c.get('fields',[]))+len(c['methods'])>=6:left[structure(c)].append(v)
    for t,c in target.items():
        if t not in claimed_t and len(c.get('fields',[]))+len(c['methods'])>=6:right[structure(c)].append(t)
    structure_candidates=[]
    for signature in left.keys() & right.keys():
        if len(left[signature])!=1 or len(right[signature])!=1:continue
        v,t=left[signature][0],right[signature][0]
        vm=collections.defaultdict(list);tm=collections.defaultdict(list)
        for item in vanilla[v]['methods']:
            if not item['name'].startswith('<'):vm[(shape(item['descriptor']),item.get('access',0)&8)].append(item)
        for item in target[t]['methods']:
            if not item['name'].startswith('<'):tm[(shape(item['descriptor']),item.get('access',0)&8)].append(item)
        suggestions=[]
        for key,vs in vm.items():
            ts=tm.get(key,[])
            if len(vs)!=1 or len(ts)!=1:continue
            original,observed=vs[0],ts[0]
            name=method_names.get((v,original['name'],original['descriptor']))
            if name:suggestions.append({'named':name,'target':observed['name'],'target_descriptor':observed['descriptor']})
        structure_candidates.append({'reference_class':v,'named':names[v],'target_class':t,
                                     'members':len(signature),'methods':suggestions,'status':'revisao_estrutura'})
    return {'flow_candidates':sorted(flow_candidates,key=lambda x:(-x['matching_unique_methods'],x['named'])),
            'structure_candidates':sorted(structure_candidates,key=lambda x:(-x['members'],x['named'])),
            'classes':sorted(result,key=lambda x:x['named']),'candidates':sorted(candidates,key=lambda x:(-x['matching_unique_methods'],x['named'])),
            'method_count':sum(len(c['methods']) for c in result),
            'methodology':'Ao menos 3 impressões normalizadas únicas, melhor candidato recíproco e vantagem mínima de 2x; métodos exigem impressão única em ambas as classes.'}



def merge_snapshot_identifications(current, previous):
    """Carry forward only non-conflicting bytecode-backed identifications."""
    merged=list((current or {}).get('classes',[]))
    by_name={item['named']:item['target_class'] for item in merged}
    by_target={item['target_class']:item['named'] for item in merged}
    for item in (previous or {}).get('classes',[]):
        name,target=item['named'],item['target_class']
        if name in by_name or target in by_target:continue
        merged.append(item);by_name[name]=target;by_target[target]=name
    return {'classes':merged}


def field_candidates_from_tiny(classes, identification, tiny_path, requested):
    """Report descriptor-compatible fields from built-in or Tiny schemas."""
    named_to_target = {item['named']: item['target_class'] for item in identification.get('classes', [])}
    builtins = {
        ('net/minecraft/client/Minecraft','theMinecraft'): 'Lnet/minecraft/client/Minecraft;',
        ('net/minecraft/client/Minecraft','theWorld'): 'Lnet/minecraft/client/multiplayer/WorldClient;',
        ('net/minecraft/client/Minecraft','thePlayer'): 'Lnet/minecraft/client/entity/EntityPlayerSP;',
        ('net/minecraft/client/Minecraft','currentScreen'): 'Lnet/minecraft/client/gui/GuiScreen;',
        ('net/minecraft/client/Minecraft','leftClickCounter'): 'I',
        ('net/minecraft/client/Minecraft','debugFPS'): 'I',
        ('net/minecraft/entity/EntityLivingBase','jumpTicks'): 'I',
        ('net/minecraft/entity/player/EntityPlayer','itemInUse'): 'Lnet/minecraft/item/ItemStack;',
    }
    definitions = {key:[value] for key,value in builtins.items()} if tiny_path is None else {}
    requested_keys = {(owner, name) for owner, name, _ in requested}
    owner = None
    if tiny_path is not None:
        with tiny_path.open(encoding='utf-8-sig') as source:
            header = source.readline().rstrip('\r\n').split('\t')
            if header[:5] != ['tiny', '2', '0', 'mcp', 'cheatbreaker']:
                raise ValueError('Tiny esperado: versão 2, namespaces mcp e cheatbreaker')
            for line in source:
                parts = line.rstrip('\r\n').split('\t')
                if len(parts) >= 3 and parts[0] == 'c':
                    owner = parts[1]
                elif len(parts) >= 5 and parts[0] == '' and parts[1] == 'f' and owner:
                    key = (owner, parts[3])
                    if key in requested_keys:
                        definitions.setdefault(key, []).append(parts[2])

    output = []
    for owner, name, expect_static in requested:
        matches = definitions.get((owner, name), [])
        item = {'owner': owner, 'name': name, 'target_owner': named_to_target.get(owner),
                'target_descriptor': None, 'candidates': [], 'status': 'review'}
        if len(matches) != 1:
            item['reason'] = 'definição ausente ou duplicada no esquema'
            output.append(item)
            continue
        missing = []
        def remap(match):
            named = match.group(1)
            if named.startswith(('java/', 'javax/', 'org/', 'io/', 'com/')):
                return match.group(0)
            target = named_to_target.get(named)
            if target is None:
                missing.append(named)
                return match.group(0)
            return 'L' + target + ';'
        item['target_descriptor'] = re.sub(r'L([^;]+);', remap, matches[0])
        if not item['target_owner'] or item['target_owner'] not in classes or missing:
            item['reason'] = 'classe ou descritor sem identificação forte'
            item['missing_classes'] = missing
        else:
            item['candidates'] = sorted(f['name'] for f in classes[item['target_owner']].get('fields', [])
                if f['descriptor'] == item['target_descriptor'] and bool(f.get('access', 0) & 8) == expect_static)
            item['reason'] = ('um candidato compatível; validar em execução' if len(item['candidates']) == 1
                              else 'nenhum candidato compatível' if not item['candidates']
                              else 'vários candidatos compatíveis; não escolher automaticamente')
        output.append(item)
    return output


def add_field_flow_hints(items, evidence_classes):
    """Add conservative behavioral hints. A hint is never a confirmed mapping."""
    for item in items:
        item['flow_candidates'] = []
        target = item.get('target_owner')
        cls = evidence_classes.get(target, {})
        for candidate in item.get('candidates', []):
            facts = set()
            for method in cls.get('methods', []):
                instructions = method.get('instructions', [])
                method_facts = set()
                for i, inst in enumerate(instructions):
                    if inst.get('owner') != target or inst.get('field') != candidate:
                        continue
                    if inst['op'] in (179,181) and i:
                        value = instructions[i-1].get('value')
                        if value in (0,10,10000): method_facts.add('write_' + str(value))
                        if inst['op']==179 and instructions[i-1].get('op')==180:
                            method_facts.add('static_from_instance')
                    if inst['op']==180 and i+7<len(instructions):
                        look = instructions[i:i+8]
                        if ([x['op'] for x in look] == [180,158,42,89,180,4,100,181]
                            and all(look[n].get('field')==candidate and look[n].get('owner')==target for n in (0,4,7))):
                            method_facts.add('guarded_decrement')
                facts.update(method_facts)
                if {'guarded_decrement','write_10','write_0'} <= method_facts:
                    facts.add('jump_same_method')
            name = item.get('name')
            if name=='leftClickCounter' and {'guarded_decrement','write_10','write_10000'} <= facts:
                item['flow_candidates'].append(candidate)
            elif name=='jumpTicks' and 'jump_same_method' in facts:
                item['flow_candidates'].append(candidate)
            elif name=='debugFPS' and len(item.get('candidates', []))==1 and 'static_from_instance' in facts:
                item['flow_candidates'].append(candidate)
        if item['flow_candidates']:
            item['reason'] += '; indícios de fluxo para: ' + ', '.join(item['flow_candidates'])
    return items
