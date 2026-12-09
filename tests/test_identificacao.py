import pathlib
import sys
import unittest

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

if __name__=='__main__':unittest.main()
