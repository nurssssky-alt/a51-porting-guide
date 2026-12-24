from pathlib import Path, PurePosixPath
import re, subprocess, xml.etree.ElementTree as ET

REQUIRED = ('device/samsung/a51', 'device/samsung/universal9611-common',
            'kernel/samsung/universal9611')

class AuditError(ValueError):
    pass

def audit(xml):
    root = ET.fromstring(xml)
    items = root.findall('project')
    if (root.tag != 'manifest' or not items or
        any(root.find(t) is not None for t in
            ('include','submanifest','remove-project','extend-project')) or
        len(items) != len(root.findall('.//project'))):
        raise AuditError('unsupported or non-flattened manifest')
    rows = {}
    for item in items:
        path = item.get('path') or item.get('name') or ''
        rev = item.get('revision') or ''
        p = PurePosixPath(path)
        if not path or p.is_absolute() or '..' in p.parts or str(p) != path or path == '.':
            raise AuditError('non-canonical project path')
        if path in rows:
            raise AuditError('duplicate project path')
        if not re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', rev):
            raise AuditError('unlocked project revision')
        rows[path] = rev
    if set(REQUIRED) - rows.keys():
        raise AuditError('missing target source role')
    return rows

def verify_required(rows, workspace):
    for path in REQUIRED:
        checkout = (workspace / path).resolve(strict=True)
        if checkout != workspace / path or not checkout.is_relative_to(workspace):
            raise AuditError('target source outside or aliased in workspace')
        def git(*args):
            return subprocess.check_output(
                ['git','--no-optional-locks','-C',str(checkout),*args],
                text=True, stderr=subprocess.PIPE).strip()
        if Path(git('rev-parse','--show-toplevel')).resolve() != checkout:
            raise AuditError('target path is not a Git project root')
        if git('rev-parse','--verify','HEAD^{commit}') != rows[path]:
            raise AuditError('HEAD differs from lock')
        if git('status','--porcelain=v1','--untracked-files=normal',
               '--ignore-submodules=none'):
            raise AuditError('dirty target project')
    return len(REQUIRED)

if __name__ == '__main__':
    try:
        rows = audit(Path('records/manifest.lock.xml').read_text(encoding='utf-8'))
        n = verify_required(rows, Path.cwd().resolve())
        print('flat pinned project entries:', len(rows), 'target roles checked:', n)
    except AuditError as e:
        raise SystemExit('BLOCKED: ' + str(e))
    except (OSError,ValueError,ET.ParseError,subprocess.CalledProcessError) as e:
        raise SystemExit('BLOCKED: ' + type(e).__name__)
