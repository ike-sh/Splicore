"""Guard the topology of the two reviewed release workflows (no network calls).

These are source-contract regressions, not a substitute for a YAML parser,
GitHub's permission model, or a real native Tag run. The workflow uses block
mappings and keeps job IDs at two-space indentation.
"""
from pathlib import Path
import re
import unittest


WORKFLOWS = Path(__file__).resolve().parents[2] / '.github' / 'workflows'


def section(text, name, indent=0):
    """Return the body of a single block-style mapping entry."""
    lines = text.splitlines()
    header = ' ' * indent + name + ':'
    starts = [n for n, line in enumerate(lines) if line.rstrip() == header]
    if len(starts) != 1:
        raise AssertionError(f'expected exactly one {header.strip()}')
    out = []
    for line in lines[starts[0] + 1:]:
        if line.strip() and not line.lstrip().startswith('#') and len(line) - len(line.lstrip()) <= indent:
            break
        out.append(line)
    return '\n'.join(out)


def keys(block, indent):
    return re.findall(r'^' + (' ' * indent) + r'([\w-]+):', block, re.M)


class ReleaseWorkflowBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stage = (WORKFLOWS / 'release.yml').read_text(encoding='utf-8')
        cls.manual = (WORKFLOWS / 'publish-release.yml').read_text(encoding='utf-8')

    def test_qualification_never_dispatches_or_publishes(self):
        self.assertCountEqual(keys(section(self.stage, 'on'), 2), ['push', 'pull_request'])
        jobs = keys(section(self.stage, 'jobs'), 2)
        self.assertCountEqual(jobs, ['prepare', 'build', 'windows-race', 'environment-diff', 'assemble',
                                     'draft', 'download-test', 'publication-ready'])
        self.assertNotRegex(self.stage, r'publish_release\.py|publish-release\.yml|gh\s+workflow\s+run|/dispatches\b|PUBLICATION_GATE')

    def test_only_tag_staging_can_write_contents(self):
        jobs = section(self.stage, 'jobs')
        writers = [name for name in keys(jobs, 2) if re.search(r'(?m)^\s*contents:\s*write\s*$', section(jobs, name, 2))]
        self.assertEqual(writers, ['draft'])
        self.assertIn("github.ref_type == 'tag'", section(jobs, 'draft', 2))
        self.assertIn("github.event_name == 'push'", section(jobs, 'draft', 2))
        self.assertNotIn('write', section(self.stage, 'permissions'))

    def test_qualification_retains_native_draft_and_candidate_paths(self):
        smoke = section(section(self.stage, 'jobs'), 'download-test', 2)
        for value in ('release-draft-roundtrip', 'release-candidate', 'linux-amd64', 'windows-amd64',
                      'ubuntu-24.04', 'windows-2025-vs2026', 'scripts/release.py verify', 'scripts/release.py smoke'):
            self.assertIn(value, smoke)
        ready = section(section(self.stage, 'jobs'), 'publication-ready', 2)
        self.assertIn('download-test', ready)
        self.assertIn('draft', ready)
        self.assertNotIn('contents: write', ready)

    def test_publication_is_only_manual_from_reviewed_main(self):
        self.assertEqual(keys(section(self.manual, 'on'), 2), ['workflow_dispatch'])
        self.assertIn('refs/heads/main', self.manual)
        self.assertIn('ike-sh/Splicore', self.manual)
        self.assertNotRegex(self.manual, r'(?m)^\s*(?:workflow_call|workflow_run|repository_dispatch|schedule|push|pull_request):')

    def test_publication_uses_one_writer_and_serializes(self):
        jobs = section(self.manual, 'jobs')
        names = keys(jobs, 2)
        writers = [name for name in names if re.search(r'(?m)^\s*contents:\s*write\s*$', section(jobs, name, 2))]
        self.assertEqual(len(writers), 1)
        self.assertGreaterEqual(len(names), 2)
        writer = section(jobs, writers[0], 2)
        self.assertRegex(writer, r'(?m)^    needs:')
        self.assertIn('group: splicore-official-release-latest-writer', section(writer, 'concurrency', 4))
        self.assertNotRegex(self.manual, r'(?m)^\s*permissions:\s*write-all\b')
        self.assertIn('version', section(self.manual, 'concurrency'))
        self.assertIn('cancel-in-progress: false', section(self.manual, 'concurrency'))
        self.assertNotRegex(self.manual, r'scripts/release\.py\s+(?:build|package|assemble)\b|gh\s+release\s+(?:create|upload|delete)\b')

    def test_bad_source_fails_before_checkout_and_tag_uses_same_lock(self):
        plan = section(section(self.manual, 'jobs'), 'plan', 2)
        rejection, later = plan.split('run: exit 1', 1)
        for field in ('event_name', 'ref', 'repository_id', 'actor_id', 'triggering_actor', 'run_attempt'):
            self.assertIn('github.' + field, rejection)
        self.assertNotIn('uses: actions/checkout', rejection)
        self.assertIn('uses: actions/checkout', later)
        tag_group = re.search(r'^  group: (.+)$', section(self.stage, 'concurrency'), re.M)[1]
        manual_group = re.search(r'^  group: (.+)$', section(self.manual, 'concurrency'), re.M)[1]
        version = 'v0.6.8'
        self.assertEqual(tag_group.replace('${{ github.ref }}', 'refs/tags/' + version),
                         manual_group.replace('${{ inputs.version }}', version))

    def test_release_actions_are_pinned(self):
        for workflow in (self.stage, self.manual):
            for target in re.findall(r'(?m)^\s*-?\s*uses:\s*(\S+)', workflow):
                if not target.startswith('./'):
                    self.assertRegex(target, r'^[A-Za-z0-9_./-]+@[0-9a-f]{40}$')


if __name__ == '__main__':
    unittest.main()
