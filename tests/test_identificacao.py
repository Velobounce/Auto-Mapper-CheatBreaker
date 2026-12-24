import pathlib
import sys
import unittest
import tempfile

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import identificar
import mappercb

def method(name, fingerprint, descriptor='()V'):
    return {'name':name,'normalized_sha256':fingerprint,'descriptor':descriptor}

def klass(methods):return {'methods':methods}

class IdentificationTest(unittest.TestCase):
    def test_unique_reciprocal_evidence_and_methods(self):
        a=klass([method('a','x'),method('b','y'),method('c','z')])
        b=klass([method('I','x'),method('II','y'),method('III','z')])
        names={'a':'net/minecraft/Example'}
        methods={('a','a','()V'):'first',('a','b','()V'):'second',('a','c','()V'):'third'}
        result=identificar.identify({'a':a},{'I':b},names,methods)
        self.assertEqual(len(result['classes']),1)
        self.assertEqual(result['method_count'],3)
        self.assertEqual(result['classes'][0]['target_class'],'I')

    def test_ambiguous_classes_never_exported(self):
        a=klass([method('a','x'),method('b','y'),method('c','z')])
        b=klass([method('I','x'),method('II','y'),method('III','z')])
        result=identificar.identify({'a':a},{'I':b,'II':b},{'a':'Example'},{})
        self.assertFalse(result['classes'])
        self.assertEqual(result['method_count'],0)

    def test_constant_pool_indices_are_not_fingerprint_identity(self):
        # ldc index differs but the referenced string and instructions match.
        cp1=[None,(1,'hello'),(8,1)]
        cp2=[None,(1,'unused'),(1,'hello'),(8,2)]
        a=bytes([18,2,87,3,59,3,60,3,61,177])
        b=bytes([18,3,87,3,59,3,60,3,61,177])
        self.assertEqual(mappercb.instruction_fingerprint(a,cp1),mappercb.instruction_fingerprint(b,cp2))
        cp2[2]=(1,'different')
        self.assertNotEqual(mappercb.instruction_fingerprint(a,cp1),mappercb.instruction_fingerprint(b,cp2))

    def test_allatori_noop_fingerprint_is_a_separate_hint(self):
        base=bytes([3,59,4,60,5,61,6,62,177])
        modified=bytes([3,59,4,60,4,89,88,5,61,6,62,177])
        self.assertNotEqual(mappercb.instruction_fingerprint(base,[]),mappercb.instruction_fingerprint(modified,[]))
        self.assertEqual(mappercb.instruction_fingerprint(base,[],simplify=True),mappercb.instruction_fingerprint(modified,[],simplify=True))
        self.assertNotEqual(mappercb.instruction_fingerprint(base,[],simplify=True),mappercb.instruction_fingerprint(bytes([3,59,4,60,5,61,6,63,177]),[],simplify=True))

    def test_structure_candidates_are_not_confirmed(self):
        methods=[method('a','1','()I'),method('b','2','(I)V'),method('c','3','(J)V'),method('d','4','()J'),method('e','5','()Z'),method('f','6','(Z)V')]
        target=[dict(m,name='x'+str(i),normalized_sha256='other'+str(i)) for i,m in enumerate(methods)]
        names={'a':'Example'}; lookup={('a','a','()I'):'health'}
        result=identificar.identify({'a':klass(methods)},{'I':klass(target)},names,lookup)
        self.assertFalse(result['classes']);self.assertEqual(result['structure_candidates'][0]['target_class'],'I')
        self.assertEqual(result['structure_candidates'][0]['methods'][0]['named'],'health')
        ambiguous=identificar.identify({'a':klass(methods)},{'I':klass(target),'J':klass(target)},names,lookup)
        self.assertFalse(ambiguous['structure_candidates'])

    def test_prior_version_remaps_changed_obfuscated_names(self):
        old={'old/A':klass([method('old1','fp1'),method('old2','fp2'),method('old3','fp3')])}
        new={'new/B':klass([method('new1','fp1'),method('new2','fp2'),method('new3','fp3')])}
        names={'old/A':'net/minecraft/Example'}
        methods={('old/A','old1','()V'):'first'}
        result=identificar.identify(old,new,names,methods)
        self.assertEqual(result['classes'][0]['target_class'],'new/B')
        self.assertEqual(result['classes'][0]['methods'][0]['target'],'new1')

    def test_snapshot_merge_does_not_override_confirmed_names(self):
        current={'classes':[{'named':'A','target_class':'x'}]}
        previous={'classes':[{'named':'A','target_class':'y'},{'named':'B','target_class':'x'},{'named':'C','target_class':'z'}]}
        merged=identificar.merge_snapshot_identifications(current,previous)
        self.assertEqual([(x['named'],x['target_class']) for x in merged['classes']],[('A','x'),('C','z')])

    def test_field_candidates_require_unique_mapped_descriptors_and_remain_review(self):
        snapshot = {'X': {'fields': [
            {'name':'one','descriptor':'LY;','access':0},
            {'name':'a','descriptor':'I','access':0},
            {'name':'b','descriptor':'I','access':0},
            {'name':'static','descriptor':'I','access':8},
        ]}}
        identification = {'classes':[{'named':'example/Owner','target_class':'X'},
                                      {'named':'example/Player','target_class':'Y'}]}
        requested = [('example/Owner','player',False),('example/Owner','delay',False),
                     ('example/Owner','singleton',True),('example/Owner','unknown',False)]
        with tempfile.TemporaryDirectory() as temp:
            tiny = pathlib.Path(temp)/'fields.tiny'
            tiny.write_text('tiny\t2\t0\tmcp\tcheatbreaker\n'
                            'c\texample/Owner\tOld\n'
                            '\tf\tLexample/Player;\tplayer\toldPlayer\n'
                            '\tf\tI\tdelay\toldDelay\n'
                            '\tf\tI\tsingleton\toldStatic\n'
                            '\tf\tLexample/Missing;\tunknown\toldUnknown\n',encoding='utf8')
            result = identificar.field_candidates_from_tiny(snapshot, identification, tiny, requested)
        self.assertEqual(result[0]['candidates'], ['one'])
        self.assertEqual(result[0]['status'], 'review')
        self.assertEqual(result[1]['candidates'], ['a','b'])
        self.assertEqual(result[2]['candidates'], ['static'])
        self.assertEqual(result[3]['candidates'], [])
        self.assertEqual(result[3]['missing_classes'], ['example/Missing'])

    def test_flow_hints_require_all_signals_and_do_not_promote(self):
        owner='A'; name='delay'
        field=lambda op: {'op':op,'owner':owner,'field':name}
        dec=[field(180),{'op':158},{'op':42},{'op':89},field(180),{'op':4,'value':1},{'op':100},field(181)]
        write10=[{'op':16,'value':10},field(181)]
        write10000=[{'op':17,'value':10000},field(181)]
        item={'name':'leftClickCounter','target_owner':owner,'candidates':[name,'other'],'reason':'ambíguo','status':'review'}
        evidence={owner:{'methods':[{'instructions':dec},{'instructions':write10},{'instructions':write10000}]}}
        out=identificar.add_field_flow_hints([item],evidence)[0]
        self.assertEqual(out['flow_candidates'],[name])
        self.assertEqual(out['status'],'review')
        incomplete={owner:{'methods':[{'instructions':dec},{'instructions':write10}]}}
        self.assertEqual(identificar.add_field_flow_hints([dict(item)],incomplete)[0]['flow_candidates'],[])

    def test_instruction_evidence_captures_field_and_signed_constant(self):
        cp=[None,(1,'A'),(7,1),(1,'f'),(1,'I'),(12,3,4),(9,2,5)]
        evidence=[]
        mappercb.instruction_fingerprint(bytes([42,16,10,181,0,6,177]),cp,evidence=evidence)
        self.assertEqual(evidence[1]['value'],10)
        self.assertEqual((evidence[2]['owner'],evidence[2]['field'],evidence[2]['descriptor']),('A','f','I'))

    def test_builtin_field_schema_without_external_tiny(self):
        identified={'classes':[{'named':'net/minecraft/client/Minecraft','target_class':'A'}]}
        classes={'A':{'fields':[{'name':'value','descriptor':'I','access':8}]}}
        result=identificar.field_candidates_from_tiny(classes,identified,None,
            [('net/minecraft/client/Minecraft','debugFPS',True)])
        self.assertEqual(result[0]['candidates'],['value'])
        self.assertEqual(result[0]['status'],'review')

if __name__=='__main__':unittest.main()
