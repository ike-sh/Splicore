"""Exercise the Snell qualification checks without starting a protocol process."""
from pathlib import Path
import runpy
import unittest

RUNNER = runpy.run_path(str(Path(__file__).with_name('snell-interop.py')))


class SnellInteropChecks(unittest.TestCase):
    def test_clean_stop_rejects_early_exit_timeout_and_forced_cleanup(self):
        stop = RUNNER['fully_stopped']
        clean = {'started': True, 'already_exited': False, 'graceful_cli_exit': 0, 'returncode': 0}
        self.assertTrue(stop(clean))
        for field in ('already_exited', 'graceful_timeout', 'terminate', 'kill'):
            with self.subTest(field=field):
                self.assertFalse(stop(dict(clean, **{field: True})))
        self.assertFalse(stop(dict(clean, started=False)))
        self.assertFalse(stop(dict(clean, returncode=1)))
        self.assertFalse(stop({'started': True, 'already_exited': False}))

    def test_idleness_requires_all_binding_and_listener_counters_zero(self):
        idle = RUNNER['sessions_idle']
        keys = RUNNER['ACTIVE_COUNTERS']
        zero = dict.fromkeys(keys, 0)
        scopes = ('inbound', 'binding')
        self.assertTrue(idle(dict.fromkeys(scopes, zero)))
        for scope in scopes:
            for key in keys:
                with self.subTest(scope=scope, key=key):
                    snapshot = dict.fromkeys(scopes, zero)
                    snapshot[scope] = dict(zero, **{key: 1})
                    self.assertFalse(idle(snapshot))


if __name__ == '__main__':
    unittest.main()
