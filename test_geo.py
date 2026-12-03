import unittest, geo

class GeoTests(unittest.TestCase):
    def test_classify(self):
        c = geo.classify_ip
        self.assertEqual(c("192.168.0.1"), "private")
        self.assertEqual(c("10.1.2.3"), "private")
        self.assertEqual(c("100.64.1.1"), "cgnat")
        self.assertEqual(c("127.0.0.1"), "loopback")
        self.assertEqual(c("8.8.8.8"), "public")
        self.assertEqual(c("bad"), "unknown")

    def test_haversine_seoul_tokyo(self):
        d = geo.haversine_km(37.5665, 126.9780, 35.6762, 139.6503)
        self.assertTrue(1130 < d < 1170, d)      # 실제로 약 1150km

    def test_min_rtt(self):
        self.assertAlmostEqual(geo.min_rtt_ms(2000), 20.0)

    def test_lookup_offline_private_and_unknown(self):
        r = geo.lookup(["192.168.0.1", "8.8.8.8"], online=False)
        self.assertEqual(r["192.168.0.1"].kind, "private")
        self.assertFalse(r["192.168.0.1"].located)

    def test_land_and_projection(self):
        land = geo.load_land()
        self.assertGreater(len(land), 50)
        p = geo.MapProjection(800, 400, [(37.5, 127.0), (35.6, 139.7)])
        x, y = p.xy(37.5, 127.0)
        self.assertTrue(0 <= x <= 800 and 0 <= y <= 400)

if __name__ == "__main__":
    unittest.main()
