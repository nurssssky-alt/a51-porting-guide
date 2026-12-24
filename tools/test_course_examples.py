"""Check the standalone host-only examples with synthetic inputs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from check_source_lock import audit, verify_required, AuditError, REQUIRED

HERE = Path(__file__).resolve().parent


def run_python(name):
    return subprocess.run([sys.executable, '-IB', str(HERE / name)],
                          capture_output=True, text=True, timeout=30)


def manifest(rev='a'*40):
    root = ET.Element('manifest')
    for path in REQUIRED:
        ET.SubElement(root, 'project', name=path, revision=rev)
    return root


class TestCourseExamples(unittest.TestCase):
    def test_zip_integrity(self):
        proc = run_python('lab_zip_integrity.py')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('negative controls pass', proc.stdout)

    def test_plan(self):
        proc = run_python('lab_product_plan.py')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('13/13 static synthetic cases passed', proc.stdout)

    def test_manifest(self):
        for revision in ('a'*40, 'b'*64):
            self.assertEqual(audit(ET.tostring(manifest(revision))), dict.fromkeys(REQUIRED, revision))
        variants = []
        base = manifest(); base.remove(base[0]); variants.append(base)
        base = manifest(); base.append(base[0]); variants.append(base)
        variants.append(manifest('branch-name'))
        base = manifest(); ET.SubElement(base, 'include', name='not-resolved.xml'); variants.append(base)
        base = manifest(); ET.SubElement(base, 'submanifest', name='not-resolved'); variants.append(base)
        base = manifest(); base[0].set('path', '/unrelated'); variants.append(base)
        base = manifest(); base[0].set('path', 'device/../target'); variants.append(base)
        base = manifest(); base[0].set('path', 'device//target'); variants.append(base)
        base = manifest(); ET.SubElement(base[0], 'project', name='nested', revision='a'*40); variants.append(base)
        variants.append(ET.Element('manifest'))
        for source in variants:
            with self.subTest(xml=ET.tostring(source)), self.assertRaises(AuditError):
                audit(ET.tostring(source))

    def test_git_state(self):
        # Three tiny private repos with one empty commit each; no network/source sync.
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve()
            rows = {}
            for path in REQUIRED:
                repo = workspace / path; repo.mkdir(parents=True)
                def git(*args):
                    return subprocess.check_output(['git', '-C', str(repo), *args], text=True, stderr=subprocess.PIPE).strip()
                git('init', '-q')
                git('-c', 'user.name=Lab', '-c', 'user.email=lab@localhost', '-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '-qm', 'lab')
                rows[path] = git('rev-parse', 'HEAD')
            self.assertEqual(verify_required(rows, workspace), 3)
            wrong = dict(rows); wrong[REQUIRED[0]] = '0'*40
            with self.assertRaisesRegex(AuditError, 'HEAD differs'):
                verify_required(wrong, workspace)
            (workspace / REQUIRED[0] / 'note.txt').write_text('own lab\n')
            with self.assertRaisesRegex(AuditError, 'dirty target'):
                verify_required(rows, workspace)


if __name__ == '__main__':
    unittest.main()
