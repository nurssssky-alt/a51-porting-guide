"""Regression tests for the documentation checker, using temporary text only."""
from pathlib import Path
import tempfile
import unittest
from check_guide import check


class TestDocumentation(unittest.TestCase):
    def inspect(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'GUIDE.md'
            path.write_text(source, encoding='utf-8')
            return check(path)

    def test_valid(self):
        errors, counts, headings, links = self.inspect(
            '# Раздел 1\n[Назад](#раздел-1)\n```bash\necho ok\n```\n'
            '```json\n{"a":1}\n```\n```xml\n<root/>\n```\n')
        self.assertEqual(errors, [])
        self.assertEqual((headings, links, sum(counts.values())), (1, 1, 3))

    def test_broken_anchor_and_duplicate(self):
        errors, _, _, _ = self.inspect('# Заголовок\n# Заголовок\n[ссылка](#нет)\n')
        self.assertEqual(len(errors), 2)
        self.assertIn('duplicate heading', errors[0])
        self.assertIn('missing anchor', errors[1])

    def test_unclosed_and_missing_file(self):
        errors, _, _, _ = self.inspect('[файл](tools/absent.py)\n```bash\necho ok\n')
        self.assertEqual(len(errors), 2)
        self.assertIn('unclosed fence', errors[0])
        self.assertIn('missing local file', errors[1])

    def test_malformed_examples(self):
        errors, _, _, _ = self.inspect('```sh\nif true; then\n```\n'
                                        '```json\n{bad}\n```\n```xml\n<x>\n```\n'
                                        '```python\nif True:\n```\n')
        self.assertEqual(len(errors), 4)

    def test_shell_commands_are_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'GUIDE.md'
            marker = Path(directory) / 'unexpected'
            path.write_text(f'```bash\ntouch "{marker}"\n```\n', encoding='utf-8')
            self.assertEqual(check(path)[0], [])
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
