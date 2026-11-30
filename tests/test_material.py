import unittest
import test_objects
from volume_keyring.material import reduces

class MaterialTests(unittest.TestCase):
    setUp=test_objects.ObjectTests.setUp
    call=test_objects.ObjectTests.call
    def test_combining_two_held_deks_recovers_destroyed_material(self):
        for name,coefficient in [('Y',2),('XY',3)]:
            self.call('object-dek',dek=name,material=coefficient)
            self.call('object-seal',id='wrap-'+name,dek=name,volume='rv',actor='right')
        self.assertEqual(self.call('object-destroy-dek',dek='shared',at=101)['status'],'destroyed')
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'readable')
        self.assertEqual(self.call('object-read',ref='old',actor='left')['status'],'unavailable')
        self.assertEqual(self.call('object-recover-dek',dek='shared',actor='right',volume='rv')['status'],'recovered')
        self.assertEqual(self.call('object-seal',id='recovered-wrap',dek='shared',actor='right',volume='rv')['status'],'sealed')
    def test_destroying_an_additional_component_breaks_derived_read(self):
        for name,coefficient in [('Y',2),('XY',3)]:
            self.call('object-dek',dek=name,material=coefficient)
            self.call('object-seal',id='wrap-'+name,dek=name,volume='rv',actor='right')
        self.call('object-destroy-dek',dek='shared',at=101)
        self.call('object-destroy-dek',dek='Y',at=101)
        self.assertEqual(self.call('object-read',ref='survivor',actor='right')['status'],'unavailable')
        self.assertEqual(self.call('object-recover-dek',dek='shared',actor='right',volume='rv')['reason'],'material_not_reconstructible_for_actor')
    def test_nonlocal_combination_is_not_pairwise_alias(self):
        self.assertTrue(reduces([3,5,7],1))
        self.assertFalse(reduces([3,5],1))
        self.assertFalse(reduces([3,7],1))
        self.assertFalse(reduces([5,7],1))
