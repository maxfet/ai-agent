"""App-local release metadata checks; no infrastructure credential or API."""
import json,tempfile,unittest
from pathlib import Path
import check_package
class ReleaseDefinition(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  (self.root/'.mfh').mkdir();self.manifest={'version_file':'VERSION','build':{'dockerfile':'Dockerfile','smoke_file':'.mfh/smoke.py'}}
  (self.root/'VERSION').write_text('1.2.28');(self.root/'Dockerfile').write_text('FROM scratch');(self.root/'.mfh/smoke.py').write_text('pass');self.save()
 def save(self):(self.root/'.mfh/application.json').write_text(json.dumps(self.manifest))
 def test_valid(self):check_package.check_release_definition(self.root)
 def test_bad_version(self):
  (self.root/'VERSION').write_text('latest')
  with self.assertRaises(ValueError):check_package.check_release_definition(self.root)
 def test_missing_build_file(self):
  (self.root/'Dockerfile').unlink()
  with self.assertRaises(ValueError):check_package.check_release_definition(self.root)
 def test_path_escape(self):
  self.manifest['build']['smoke_file']='../outside';self.save()
  with self.assertRaises(ValueError):check_package.check_release_definition(self.root)
 def test_malformed_request_template(self):
  (self.root/'.mfh/release-request.template.json').write_text('{')
  with self.assertRaises(ValueError):check_package.check_release_definition(self.root)
