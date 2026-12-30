"""Offline guard for the app's shared-delivery boundary; no server or hook activation."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class SharedDeliveryContract(unittest.TestCase):
    def test_worker_implementation_is_not_forked(self):
        self.assertFalse((ROOT / '.githooks' / 'post-commit').exists())
        text = (ROOT / 'docs' / 'agent-routing.md').read_text()
        self.assertIn('massimo/ai-agent', text)
        self.assertIn('mfh-deliver', text)
        self.assertIn('not active', text)

    def test_required_workflow_has_no_unqualified_cancellation(self):
        text = (ROOT / '.gitea/workflows/pr-blocking-validation.yml').read_text()
        self.assertIn('name: PR Blocking Validation', text)
        self.assertIn('  blocking-checks:', text)
        self.assertNotIn('\nconcurrency:', text)
        self.assertNotIn('\n    concurrency:', text)


if __name__ == '__main__':
    unittest.main()
