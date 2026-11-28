import json
from pathlib import Path
import unittest
from app import create_app
from services.input_normalization import normalize_payload

class NormalizationTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app().test_client()

    def test_shared_browser_server_cases(self):
        cases = json.loads((Path(__file__).parent / 'fixtures/normalization.json').read_text())
        for case in cases:
            with self.subTest(case['name']):
                payload, warnings = normalize_payload(case['input'])
                self.assertEqual(payload, case['expected'])
                self.assertEqual(len(warnings), case['warning_count'])
                self.assertEqual(normalize_payload(payload), (payload, []))

    def test_odd_hex_round_trip_and_key_not_echoed(self):
        fields = dict(algorithm='rc4', key='0xabc', key_encoding='hex')
        encrypted = self.client.post('/api/encrypt', json={**fields,'plaintext':'0xF:AB','input_format':'hex'}).get_json()
        self.assertEqual(encrypted['plaintext']['hex'], '0FAB')
        self.assertEqual(len(encrypted['warnings']),4)
        self.assertNotIn('0ABC', json.dumps(encrypted))
        decrypted = self.client.post('/api/decrypt',json={**fields,'ciphertext':encrypted['ciphertext']['hex']}).get_json()
        self.assertEqual(decrypted['recovered']['hex'],'0FAB')
        self.assertEqual(decrypted['record'], encrypted['record'])

    def test_rc4_short_binary_explains_changed_message(self):
        result = self.client.post('/api/encrypt',json=dict(algorithm='rc4',key='Key',plaintext='101',input_format='binary')).get_json()
        self.assertEqual(result['plaintext']['binary'],'00000101')
        self.assertIn('5 leading zero bits',result['warnings'][0]['message'])

    def test_base64_repair_and_critical_rejections(self):
        for raw in ['QQ', 'QQ=', 'QQ===', 'QUJD=', '_w']:
            with self.subTest(raw):
                response=self.client.post('/api/decrypt',json=dict(algorithm='rc4',key='Key',ciphertext=raw,ciphertext_encoding='base64'))
                self.assertEqual(response.status_code,200)
                self.assertTrue(response.get_json()['warnings'])
        for raw in ['Q', 'Q=Q=', 'Q!Q=', 'QR==']:
            with self.subTest(raw):
                self.assertEqual(self.client.post('/api/decrypt',json=dict(algorithm='rc4',key='Key',ciphertext=raw,ciphertext_encoding='base64')).status_code,400)

    def test_a51_15_digit_key_and_exact_bits(self):
        fields=dict(algorithm='a51',key='123456789ABCDEF',count='0x1_34',plaintext='101',input_format='binary')
        response=self.client.post('/api/encrypt',json=fields)
        self.assertEqual(response.status_code,200)
        result=response.get_json()
        self.assertEqual(result['plaintext']['bit_length'],3)
        self.assertEqual(len(result['warnings']),2)
        fields.update(ciphertext=result['ciphertext']['hex'],bit_length=3)
        self.assertEqual(self.client.post('/api/decrypt',json=fields).get_json()['recovered']['binary'],'101')

    def test_no_truncation_or_guessing_invalid_inputs(self):
        for payload in [dict(key='-1',key_encoding='hex'),dict(key='A'*513,key_encoding='hex'),dict(plaintext='ABG',input_format='hex'),dict(plaintext='A'*32769,input_format='hex')]:
            response=self.client.post('/api/encrypt',json={**dict(algorithm='rc4',key='Key',plaintext='text'),**payload})
            self.assertEqual(response.status_code,400)
        response=self.client.post('/api/decrypt',json=dict(algorithm='a51',key='1223456789ABCDEF',count=308,ciphertext='FF',bit_length=3))
        self.assertEqual(response.status_code,400)

    def test_visualization_matches_normalized_encryption(self):
        fields=dict(algorithm='rc4',key='0xabc',key_encoding='hex',plaintext='F',input_format='hex')
        response=self.client.post('/api/visualize',json=fields)
        self.assertEqual(response.status_code,200)
        self.assertEqual(len(response.get_json()['warnings']),3)

    def test_any_file_bytes_can_round_trip_as_hex(self):
        original=bytes(range(256)) + 'مرحبا🙂\r\n'.encode('utf8')
        fields=dict(algorithm='rc4',key='Key')
        encrypted=self.client.post('/api/encrypt',json={**fields,'plaintext':original.hex(),'input_format':'hex'}).get_json()
        result=self.client.post('/api/decrypt',json={**fields,'ciphertext':encrypted['ciphertext']['hex']}).get_json()
        self.assertEqual(bytes.fromhex(result['recovered']['hex']),original)
