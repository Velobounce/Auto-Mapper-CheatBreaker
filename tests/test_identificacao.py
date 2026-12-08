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

if __name__=='__main__':unittest.main()

