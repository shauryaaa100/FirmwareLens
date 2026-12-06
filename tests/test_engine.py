import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import engine


class EngineTests(unittest.TestCase):
    def test_entropy_erased_and_random_like(self):
        self.assertEqual(engine.entropy(b'\xff'*200),0.0)
        self.assertAlmostEqual(engine.entropy(bytes(range(256))),8.0,places=6)

    def test_checksum_known_values(self):
        self.assertEqual(engine.digest(b'abc'),
                         'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertIsInstance(engine.jcrc(b'abc'),int)

    def test_bounds_checked_fdt(self):
        self.assertIsNone(engine.parse_fdt(b'not-fdt'*20,0))
        self.assertIsNone(engine.parse_fdt(engine.FDT_MAGIC+b'\x00'*100,0))
        self.assertIsNone(engine.parse_fdt(engine.FDT_MAGIC+b'\xff'*40,0))

    def test_bootlog_partition_parsing(self):
        log='''0x000000000000-0x000001000000 : "global"
0x000000050000-0x000000060000 : "dtb"
[1.0] fs_mgr: Enabling dm-crypt for /app
[2.0] fs_mgr: Enabling dm-verity for app
=> printenv
'''
        got=engine.inspect_bootlog(log)
        self.assertEqual(got['partition_map'][1]['name'],'dtb')
        self.assertEqual(got['partition_map'][1]['start'],0x50000)
        self.assertTrue(got['facts']['dm_crypt_app'])
        self.assertTrue(got['facts']['uart_boot_interaction'])

    def test_no_unsound_claims_on_synthetic_image(self):
        got=engine.analyze(bytes(range(256))*16,'synthetic.bin')
        self.assertEqual(got['image']['size_bytes'],4096)
        self.assertFalse(got['bootlog']['present'])
        self.assertEqual(got['jffs2']['node_total'],0)
        self.assertEqual(got['fit']['fit_images'],[])
        self.assertEqual(got['partitions'],[])
        self.assertEqual(got['findings'],[])

    def test_malformed_short_image(self):
        with self.assertRaises(ValueError):
            engine.analyze(b'123')

    def test_markdown_json_are_metadata_only(self):
        got=engine.analyze(b'X'*128,'test.bin')
        self.assertIn('## Explicit limitations',engine.markdown_report(got))
        self.assertIn('"findings":',engine.json_report(got))

    def test_reference_z43q_if_available(self):
        path=Path('/mnt/data/dump_z43q.bin')
        if not path.is_file():
            self.skipTest('Private reference dump not distributed with the application')
        r=engine.analyze(path.read_bytes(),path.name)
        self.assertEqual(r['image']['sha256'],
                         'b95db3addcb9751fad03e1d208f0fd6b95c3aeabf11572cc86585105491f9ac9')
        self.assertEqual(r['jffs2']['node_total'],394)
        self.assertEqual(r['jffs2']['crc_valid_obsolete_data_records'],341)
        self.assertEqual(sum(i['signature_status']=='verified' for f in r['fit']['fit_images'] for i in f['images']),2)
        # Verify that the fingerprint-based partition fallback works without a boot log.
        self.assertEqual(len(r['partitions']),6)
        self.assertIn('heuristic',r['partitions'][0]['source'].lower())


if __name__=='__main__':
    unittest.main()
