#!/usr/bin/env python3
"""Local class-file inventory and conservative reference-based mapping."""
from __future__ import annotations
__author__ = "Velobounce"
import argparse, collections, hashlib, json, os, pathlib, re, struct, sys, time, zipfile
from datetime import datetime, timezone
import identificar

def show_banner():
    title = 'MapperCB  |  Velobounce'
    if sys.stdout.isatty():
        for frame in ('[=   ]','[==  ]','[=== ]','[====]'):
            print('\r'+title+'  '+frame, end='', flush=True)
            time.sleep(0.12)
        print('\r'+title+'  [ OK ]')
    else:
        print(title)

class Reader:
    def __init__(self, data): self.data, self.pos = data, 0
    def take(self, n):
        if n < 0 or self.pos + n > len(self.data): raise ValueError('arquivo de classe truncado')
        out = self.data[self.pos:self.pos+n]; self.pos += n; return out
    def u1(self): return self.take(1)[0]
    def u2(self): return struct.unpack('>H', self.take(2))[0]
    def u4(self): return struct.unpack('>I', self.take(4))[0]

def shape(desc):
    return re.sub(r'L([^;]+);', lambda m: 'L'+(m.group(1) if m.group(1).startswith(('java/','javax/','org/','io/','com/')) else '?')+';', desc)

def instruction_fingerprint(code,cp, *, simplify=False, evidence=None):
    """Normalize constant-pool indices and branch offsets, preserving JVM opcodes."""
    def cp_description(idx):
        if idx<=0 or idx>=len(cp) or cp[idx] is None:return 'invalid'
        x=cp[idx];tag=x[0]
        if tag in (9,10,11):
            owner=cp[x[1]];nt=cp[x[2]]
            if not owner or not nt or owner[0]!=7 or nt[0]!=12:return 'invalid'
            name=cp[owner[1]][1]; member=cp[nt[1]][1]; desc=cp[nt[2]][1]
            external=name.startswith(('java/','javax/','org/','io/','com/'))
            return str(tag)+':'+(name+':'+member if external else '?')+':'+shape(desc)
        if tag==7:
            name=cp[x[1]][1];return 'class:'+(name if name.startswith(('java/','javax/','org/','io/','com/')) else '?')
        if tag==8:
            value=cp[x[1]][1]
            return 'str:'+value if len(value)<=128 and value.isprintable() else 'str'
        if tag in (3,4,5,6):return str(tag)+':'+x[1].hex()
        return 'cp:'+str(tag)
    tokens=[];pos=0
    try:
        while pos<len(code):
            start=pos;op=code[pos];pos+=1;token=str(op)
            record={'op':op}
            if 2 <= op <= 8: record['value']=op-3
            if op in (170,171):
                pos += (-pos)%4
                if pos+8>len(code):return None
                pos+=4
                if op==170:
                    low,high=struct.unpack_from('>ii',code,pos);pos+=8; n=high-low+1
                    if n<0 or n>100000:return None
                    token+=':'+str(low)+':'+str(high);pos+=4*n
                else:
                    n=struct.unpack_from('>i',code,pos)[0];pos+=4
                    if n<0 or n>100000:return None
                    for k in range(n):token+=':'+str(struct.unpack_from('>i',code,pos+8*k)[0])
                    pos+=8*n
            elif op==196:
                if pos>=len(code):return None
                sub=code[pos];length=5 if sub==132 else 3
                token+=':'+code[pos:pos+length].hex();pos+=length
            elif op in (18,19,20,178,179,180,181,182,183,184,185,186,187,189,192,193,197):
                length=1 if op==18 else 2
                if pos+length>len(code):return None
                idx=code[pos] if length==1 else struct.unpack_from('>H',code,pos)[0];pos+=length
                token+=':'+cp_description(idx)
                if evidence is not None and op in (178,179,180,181) and 0<idx<len(cp):
                    ref=cp[idx]
                    if ref and ref[0]==9:
                        owner=cp[ref[1]];nt=cp[ref[2]]
                        if owner and nt and owner[0]==7 and nt[0]==12:
                            record.update(owner=cp[owner[1]][1],field=cp[nt[1]][1],descriptor=cp[nt[2]][1])
                if op in (185,186):pos+=2
                elif op==197:token+=':'+str(code[pos]);pos+=1
            elif op in (16,21,22,23,24,25,54,55,56,57,58,169,188):
                if op==16: record['value']=int.from_bytes(code[pos:pos+1], 'big', signed=True)
                token+=':'+str(code[pos]);pos+=1
            elif op in (17,132):
                if op==17: record['value']=int.from_bytes(code[pos:pos+2], 'big', signed=True)
                token+=':'+code[pos:pos+2].hex();pos+=2
            elif op in (*range(153,169),198,199):pos+=2
            elif op in (200,201):pos+=4
            if pos>len(code) or pos<=start:return None
            tokens.append(token)
            if evidence is not None: evidence.append(record)
    except (IndexError,TypeError,struct.error):
        if evidence is not None: evidence.clear()
        return None
    if simplify:
        # Allatori can insert category-1 value, dup, pop2: the sequence has
        # no net stack effect. This is a matching hint, not a bytecode rewrite;
        # branch targets and exception tables are not modelled here.
        removable={1,2,3,4,5,6,7,8,16,17,21,23,25,*range(26,30),*range(34,38),*range(42,46)}
        cleaned=[]; i=0
        while i<len(tokens):
            opcode=int(tokens[i].split(':',1)[0])
            if opcode in removable and tokens[i+1:i+3]==['89','88']:
                i+=3
            else:
                cleaned.append(tokens[i]); i+=1
        tokens=cleaned
    return hashlib.sha256('|'.join(tokens).encode('utf-8','surrogatepass')).hexdigest() if len(tokens)>=8 else None

def parse(data, *, capture_evidence=False):
    r=Reader(data)
    if r.u4()!=0xcafebabe: raise ValueError('assinatura de classe inválida')
    r.take(4); count=r.u2(); cp=[None]*count; i=1
    while i<count:
        t=r.u1()
        if t==1: cp[i]=(t,r.take(r.u2()).decode('utf-8','replace'))
        elif t in (3,4): cp[i]=(t,r.take(4))
        elif t in (5,6): cp[i]=(t,r.take(8)); i+=1
        elif t in (7,8,16,19,20): cp[i]=(t,r.u2())
        elif t in (9,10,11,12,17,18): cp[i]=(t,r.u2(),r.u2())
        elif t==15: cp[i]=(t,r.u1(),r.u2())
        else: raise ValueError('tag de constant pool desconhecida: '+str(t))
        i+=1
    def text(index):
        if not 0<index<count or cp[index] is None or cp[index][0]!=1: raise ValueError('índice UTF inválido')
        return cp[index][1]
    def cname(index):
        if not index: return None
        if not 0<index<count or cp[index] is None or cp[index][0]!=7: raise ValueError('índice de classe inválido')
        return text(cp[index][1])
    access=r.u2(); name=cname(r.u2()); parent=cname(r.u2()); interfaces=[cname(r.u2()) for _ in range(r.u2())]
    def members(method):
        result=[]
        for _ in range(r.u2()):
            flags=r.u2(); n=text(r.u2()); desc=text(r.u2()); code=None
            for _ in range(r.u2()):
                attr=text(r.u2()); length=r.u4(); value=r.take(length)
                if method and attr=='Code':
                    cr=Reader(value); cr.take(4); code=cr.take(cr.u4())
            member={'name':n,'descriptor':desc,'access':flags, 'code_length':len(code) if code is not None else None,
                           'code_sha256':hashlib.sha256(code).hexdigest() if code is not None else None,
                           'normalized_sha256':instruction_fingerprint(code,cp) if code is not None else None,
                           'flow_hint_sha256':instruction_fingerprint(code,cp,simplify=True) if code is not None else None}
            if method and capture_evidence and code is not None:
                evidence=[]
                instruction_fingerprint(code,cp,evidence=evidence)
                member['instructions']=evidence
            result.append(member)
        return result
    fields=members(False); methods=members(True)
    for _ in range(r.u2()): r.u2(); r.take(r.u4())
    constants=sorted({v[1] for v in cp if v and v[0]==1 and len(v[1])<=512 and v[1].isprintable()})
    return {'name':name,'super':parent,'interfaces':interfaces,'access':access,'fields':fields,'methods':methods,'utf8_constants':constants,
            'sha256':hashlib.sha256(data).hexdigest()}

def discover():
    base=pathlib.Path(os.environ.get('APPDATA',''))/'CheatBreaker'/'downloads'/'versions'
    options=sorted(base.glob('*/*.patch'),key=lambda p:p.stat().st_mtime,reverse=True)
    if not options: raise FileNotFoundError('Nenhum .patch do CheatBreaker encontrado; informe --input.')
    return options[0]

def scan(path):
    classes={}; errors=[]
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if not info.filename.endswith('.class'): continue
            try:
                if info.file_size>16*1024*1024: raise ValueError('classe excede 16 MiB')
                c=parse(z.read(info))
                if c['name'] in classes: raise ValueError('nome de classe duplicado')
                classes[c['name']]=c
            except (ValueError,IndexError,KeyError,struct.error) as ex: errors.append({'entry':info.filename,'error':str(ex)})
    return classes,errors

def bag(c):
    b=collections.Counter()
    for f in c['fields']: b['F:'+shape(f['descriptor'])+':'+str(f['access'] & 0x0008)]+=1
    for m in c['methods']:
        b['M:'+shape(m['descriptor'])+':'+str(m['access'] & 0x0008)]+=1
        if m['code_length'] is not None: b['L:'+shape(m['descriptor'])+':'+str(m['code_length'])]+=1
    return b

def semantic_candidates(classes):
    # Search surviving constant-pool text, not the obfuscated identifier itself.
    # These are search leads only; names can occur in unrelated classes or data.
    rules={'nametag':5,'name_tag':5,'nameplate':5,'rendername':5,'displayname':3,'scoreboard':3,'teamcolor':4,'team':1}
    result=[]
    for c in classes.values():
        evidence=[]
        for value in c.get('utf8_constants',[]):
            low=value.lower()
            matches=[(term,weight) for term,weight in rules.items() if term in low]
            if matches:
                best=max(matches,key=lambda x:x[1]);evidence.append((best[1],value))
        if evidence:
            evidence.sort(key=lambda x:(-x[0],x[1])); score=sum(x[0] for x in evidence[:8])
            result.append({'class':c['name'],'score':score,'evidence':[s for _,s in evidence[:8]],'status':'candidate_requires_review'})
    return sorted(result,key=lambda x:(-x['score'],x['class']))[:40]

def compare(ref,target):
    # Index features to avoid a quadratic scan over unrelated classes.
    bags={n:bag(c) for n,c in target.items()}; index=collections.defaultdict(set)
    hashes=collections.defaultdict(list)
    for n,c in target.items(): hashes[c['sha256']].append(n)
    for n,b in bags.items():
        for key in b: index[key].add(n)
    out=[]
    for old,c in ref.items():
        exact=hashes.get(c['sha256'],[])
        if len(exact)==1:
            out.append({'reference':old,'exact_byte_match':exact[0], 'candidates':[], 'status':'identical'})
            continue
        a=bag(c); candidates=set()
        for key in a: candidates.update(index.get(key,()))
        scored=[]
        for n in candidates:
            b=bags[n]; union=sum((a|b).values()); score=sum((a&b).values())/union if union else 0
            if score>=0.55: scored.append((score,n))
        scored.sort(key=lambda x:(-x[0],x[1])); best=scored[:5]
        out.append({'reference':old,'exact_byte_match':exact[0] if len(exact)==1 else None,
                    'candidates':[{'class':n,'score':round(score,4)} for score,n in best],
                    'status':'identical' if len(exact)==1 else 'review' if best else 'unmatched'})
    return out

def main():
    show_banner()
    p=argparse.ArgumentParser(description='MapperCB: inventário local e comparação conservadora de classes Java.')
    p.add_argument('--input',type=pathlib.Path,help='JAR ou .patch do CB; detectado automaticamente se omitido')
    p.add_argument('--reference',type=pathlib.Path,help='JAR ou .patch anterior para comparar')
    p.add_argument('--output',type=pathlib.Path,help='caminho do relatório TXT')
    p.add_argument('--snapshot',type=pathlib.Path,help='salva inventário como referência JSON')
    p.add_argument('--fields-tiny',type=pathlib.Path,help='esquema Tiny v2 opcional para campos do Boull (por padrão, usa descritores internos)')
    p.add_argument('--no-state-update',action='store_true',help='não alterar o snapshot padrão')
    p.add_argument('--vanilla',type=pathlib.Path,default=pathlib.Path(os.environ.get('APPDATA',''))/'.minecraft'/'versions'/'1.8.9'/'1.8.9.jar',help='Minecraft 1.8.9 original')
    args=p.parse_args(); path=args.input or discover()
    classes,errors=scan(path)
    report={'format':'mappercb-1','generated_utc':datetime.now(timezone.utc).isoformat(),
            'input':str(path.resolve()),'input_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'class_count':len(classes),'parse_errors':errors,'classes':list(classes.values())}
    report['semantic_candidates']={'player_names_and_teams':semantic_candidates(classes)}
    refs=pathlib.Path(__file__).resolve().parent/'referencias'/'minecraft-1.8.9'
    if args.vanilla.is_file() and all((refs/n).is_file() for n in ('classes.csv','methods.csv')):
        vanilla,vanilla_errors=scan(args.vanilla)
        if vanilla_errors: raise ValueError('Falha ao ler classes da referência Minecraft: '+str(len(vanilla_errors)))
        vnames,vmethods=identificar.load_reference(refs)
        report['identification']=identificar.identify(vanilla,classes,vnames,vmethods)
        report['identification']['reference_jar']=str(args.vanilla.resolve())
        report['identification']['reference_sha256']=hashlib.sha256(args.vanilla.read_bytes()).hexdigest()
    else:
        report['identification_error']='Minecraft 1.8.9 original ou arquivos públicos de referência ausentes; use --vanilla.'
    if 'identification' in report:
        requested = [
            ('net/minecraft/client/Minecraft', 'theMinecraft', True),
            ('net/minecraft/client/Minecraft', 'theWorld', False),
            ('net/minecraft/client/Minecraft', 'thePlayer', False),
            ('net/minecraft/client/Minecraft', 'currentScreen', False),
            ('net/minecraft/client/Minecraft', 'leftClickCounter', False),
            ('net/minecraft/client/Minecraft', 'debugFPS', True),
            ('net/minecraft/entity/EntityLivingBase', 'jumpTicks', False),
            ('net/minecraft/entity/player/EntityPlayer', 'itemInUse', False),
        ]
        field_candidates = identificar.field_candidates_from_tiny(
            classes, report.get('identification', {}), args.fields_tiny, requested)
        selected = {item['target_owner'] for item in field_candidates if item.get('target_owner')}
        evidence_classes = {}
        with zipfile.ZipFile(path) as archive:
            for name in selected:
                try:
                    info=archive.getinfo(name + '.class')
                    if info.file_size>16*1024*1024: raise ValueError('classe excede 16 MiB')
                    evidence_classes[name]=parse(archive.read(info),capture_evidence=True)
                except (KeyError, ValueError, IndexError, struct.error):
                    continue
        report['field_candidates'] = identificar.add_field_flow_hints(field_candidates,evidence_classes)
    state=pathlib.Path(__file__).resolve().parent/'estado'/'ultima-versao.json' 
    reference=args.reference or (state if state.is_file() else None)
    if reference:
        if reference.suffix.lower()=='.json':
            previous=json.loads(reference.read_text(encoding='utf-8')); old={c['name']:c for c in previous['classes']}
        else: old,_=scan(reference)
        report['reference']=str(reference.resolve())
        report['comparison']=compare(old,classes)
        # Carry only earlier bytecode-backed names; structural leads never become
        # confirmed mappings merely because they persisted across versions.
        if reference.suffix.lower()=='.json' and previous.get('identification'):
            old_named=previous['identification'].get('classes',[])
            prior_names={c['target_class']:c['named'] for c in old_named}
            prior_methods={(c['target_class'],m['target'],m['target_descriptor']):m['named']
                           for c in old_named for m in c.get('methods',[])}
            if prior_names:report['previous_identification']=identificar.identify(old,classes,prior_names,prior_methods)
    if args.snapshot:
        args.snapshot.parent.mkdir(parents=True,exist_ok=True);args.snapshot.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    listing=args.output or pathlib.Path(__file__).resolve().parent/'relatorios'/('mappercb-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.txt')
    if listing.suffix.lower() != '.txt': raise ValueError('O relatório precisa ter extensão .txt')
    listing.parent.mkdir(parents=True,exist_ok=True)
    if 'identification' in report:
        print('Mappings identificados:',len(report['identification']['classes']),'classes,',report['identification']['method_count'],'métodos')
        print('Candidatos para revisão:',len(report['identification'].get('structure_candidates',[])),'por estrutura,',len(report['identification'].get('flow_candidates',[])),'por fluxo')
    else: print('Identificação indisponível:',report['identification_error'])
    with listing.open('w',encoding='utf-8',newline='\n') as f:
        f.write('MapperCB — inventário completo de símbolos no arquivo analisado\n')
        f.write('NOMES OBSERVADOS no bytecode; nomes ofuscados não foram desofuscados.\n')
        f.write('Origem: '+str(path.resolve())+'\nSHA-256: '+report['input_sha256']+'\n\n')
        if 'identification' in report:
            f.write('CLASSES E MÉTODOS IDENTIFICADOS POR COMPARAÇÃO (EVIDÊNCIA FORTE, NÃO PROVA)\n')
            for identified in report['identification']['classes']:
                f.write(identified['named']+' -> '+identified['target_class']+' (métodos únicos em comum: '+str(identified['matching_unique_methods'])+')\n')
                for method in identified['methods']:f.write('  '+method['named']+' -> '+method['target']+' '+method['target_descriptor']+'\n')
            f.write('\nCANDIDATOS POR FLUXO NORMALIZADO — EXIGEM REVISÃO\n')
            for candidate in report['identification'].get('flow_candidates',[]):
                f.write(candidate['named']+' -> '+candidate['target_class']+' [pistas: '+str(candidate['matching_unique_methods'])+']\n')
                for method in candidate['methods']:f.write('  '+method['named']+' -> '+method['target']+' '+method['target_descriptor']+' [revisão]\n')
            f.write('\nCANDIDATOS POR ESTRUTURA — EXIGEM REVISÃO, NÃO SÃO MAPPINGS CONFIRMADOS\n')
            for candidate in report['identification'].get('structure_candidates',[]):
                f.write(candidate['named']+' -> '+candidate['target_class']+' [membros: '+str(candidate['members'])+']\n')
                for method in candidate['methods']:f.write('  '+method['named']+' -> '+method['target']+' '+method['target_descriptor']+' [revisão]\n')
            f.write('\n')
        if 'previous_identification' in report:
            f.write('MAPPINGS DA VERSÃO ANTERIOR COM EVIDÊNCIA FORTE\n')
            for item in report['previous_identification']['classes']:
                f.write(item['named']+' -> '+item['target_class']+' [métodos únicos: '+str(item['matching_unique_methods'])+']\n')
                for method in item['methods']:f.write('  '+method['named']+' -> '+method['target']+' '+method['target_descriptor']+'\n')
            f.write('\n')
        if 'field_candidates' in report:
            f.write('CANDIDATOS DE CAMPOS BOULL — EXIGEM VALIDAÇÃO EM EXECUÇÃO\n')
            for item in report['field_candidates']:
                f.write('  ' + item['owner'] + '.' + item['name'] + ' -> ' + str(item['target_owner']) +
                        ' ' + str(item['target_descriptor']) + ': ' + ', '.join(item['candidates']) +
                        ' [' + item['reason'] + ']\n')
            f.write('\n')
        f.write('PISTAS PARA NOMES DE JOGADORES E TIMES — NÃO SÃO MAPPINGS CONFIRMADOS\n')
        for candidate in report['semantic_candidates']['player_names_and_teams']:
            f.write('  '+candidate['class']+' [pontuação '+str(candidate['score'])+']\n')
            for item in candidate['evidence']: f.write('    texto no pool: '+item+'\n')
        f.write('\n')
        for c in sorted(classes.values(),key=lambda x:x['name']):
            f.write('CLASSE '+c['name']+'\n')
            f.write('  SUPER '+str(c['super'])+'\n')
            for member in c['fields']:
                f.write('  CAMPO '+member['name']+' '+member['descriptor']+'\n')
            for member in c['methods']:
                f.write('  METODO '+member['name']+' '+member['descriptor']+'\n')
            f.write('\n')
        if 'comparison' in report:
            f.write('\nCOMPARAÇÃO COM A VERSÃO ANTERIOR — CANDIDATOS, NÃO NOMES CONFIRMADOS\n')
            for item in report['comparison']:
                if item['exact_byte_match']:
                    f.write(item['reference']+' -> '+item['exact_byte_match']+' [bytes idênticos]\n')
                elif item['candidates']:
                    f.write(item['reference']+' -> '+', '.join(x['class']+' ('+str(x['score'])+')' for x in item['candidates'])+' [revisão necessária]\n')
                else: f.write(item['reference']+' -> não identificado\n')
    print('Inventário TXT:',listing.resolve())
    if not errors and not args.no_state_update:
        state.parent.mkdir(parents=True,exist_ok=True)
        temporary=state.with_suffix('.tmp')
        temporary.write_text(json.dumps({'format':'mappercb-snapshot-1','input':str(path.resolve()),'input_sha256':report['input_sha256'],'classes':report['classes'],'identification':identificar.merge_snapshot_identifications(report.get('identification'),report.get('previous_identification'))},ensure_ascii=False),encoding='utf-8')
        temporary.replace(state)
    print(f'Arquivo: {path}\nClasses: {len(classes)}\nErros: {len(errors)}\nRelatório: {listing.resolve()}')
    if reference:
        counts=collections.Counter(x['status'] for x in report['comparison']); print('Comparação:',dict(counts))
    if errors: return 2
    return 0

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,KeyError,zipfile.BadZipFile) as e: print('Erro:',e,file=sys.stderr);sys.exit(1)
