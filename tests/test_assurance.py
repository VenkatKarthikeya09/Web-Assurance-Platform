import json,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from assurance import allowed,to_sarif
class AssuranceTests(unittest.TestCase):
 def test_scope_exact_hostname(self):
  scope={"targets":[{"hostname":"app.example.test","schemes":["https"]}]}
  from urllib.parse import urlparse
  self.assertTrue(allowed(urlparse("https://app.example.test"),scope))
  self.assertFalse(allowed(urlparse("https://evilapp.example.test"),scope))
 def test_sarif_shape(self):
  data=to_sarif({"findings":[{"id":"X","title":"Issue","severity":"high","confidence":"high","evidence":{},"recommendation":"Fix"}]})
  self.assertEqual(data["version"],"2.1.0")
  self.assertEqual(data["runs"][0]["results"][0]["level"],"error")
if __name__=="__main__":unittest.main()
