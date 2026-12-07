"""Guard this release's deliberately simple Railway V3 Dockerfile.
This is a source guard, not a full Dockerfile parser or Railway build emulator.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = 'python:3.13.18-alpine3.24@sha256:bbc0290146ebe0a8b9a8ed07d3f2c7bdeb4d917fc93300a4e47490c8b5a11b48'


def instructions(source):
    # Join Dockerfile continuation lines and ignore full-line comments.
    lines = [l for l in source.splitlines() if not l.lstrip().startswith('#')]
    return re.sub(r'\\\s*\n', ' ', '\n'.join(lines)).splitlines()


def guard_mounts(source):
    for line in instructions(source):
        if re.match(r'^\s*RUN\s+', line, re.I) and re.search(r'(?:^|\s)--mount(?:=|\s)', line, re.I):
            raise ValueError('This release deliberately forbids all Dockerfile RUN mounts')


class BuilderCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / 'Dockerfile').read_text()
        self.lines = [s.strip() for s in instructions(self.source) if s.strip()]

    def test_no_run_mounts(self):
        guard_mounts(self.source)

    def test_old_bind_mount_rejected(self):
        with self.assertRaises(ValueError):
            guard_mounts('RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels,ro pip install x')

    def test_continuation_mount_rejected(self):
        with self.assertRaises(ValueError):
            guard_mounts('run \\\n  --mount=type=bind,source=x,target=y echo x')

    def test_comments_and_cache_free_install_allowed(self):
        guard_mounts('# RUN --mount=type=bind\nRUN python -m pip install --no-cache-dir x')

    def test_pinned_base_and_binary_only_install(self):
        self.assertEqual([s for s in self.lines if s.startswith('FROM ')], ['FROM '+BASE])
        self.assertIn('RUN apk upgrade --no-cache', self.lines)
        runs = [s for s in self.lines if s.startswith('RUN python -m pip install ')]
        self.assertEqual(len(runs), 1)
        for required in ('--no-cache-dir', '--only-binary=:all:', '-r requirements.txt', '&& python -m pip check', '&& python -m pip uninstall -y setuptools wheel pip', '&& rm -rf /usr/local/lib/python3.13/ensurepip'):
            self.assertIn(required, runs[0])

    def test_nonroot_and_migration_entrypoint(self):
        self.assertEqual(self.lines[-2:], ['USER 10001:10001', 'CMD ["python", "volume_startup.py"]'])
        self.assertTrue(any(s.startswith('COPY volume_startup.py ') for s in self.lines))
        self.assertIn('RUN mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data', self.lines)


if __name__ == '__main__':
    unittest.main()
