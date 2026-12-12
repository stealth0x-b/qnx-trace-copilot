import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qtc.security import MAX_TRACE_FILE_BYTES, Workspace, safe_child_env
from qtc.targets import SshConfig, SshTarget


class HostTraceTests(unittest.TestCase):
    def test_capture_copy_and_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / 'key'; key.touch()
            known = root / 'known'; known.touch()
            printer = root / 'sdk/usr/bin/traceprinter'
            printer.parent.mkdir(parents=True); printer.touch()
            ws = Workspace(root / 'workspace')
            with mock.patch.dict(os.environ, {'QNX_HOST': str(root / 'sdk')}), mock.patch('qtc.targets.shutil.which', side_effect=['/usr/bin/ssh', '/usr/bin/scp']):
                target = SshTarget(SshConfig(2222, 'root', key, known))
                local = ws.path('traces/trace.kev')
                def run(argv, **kwargs):
                    if argv[0] == '/usr/bin/scp':
                        local.write_bytes(b'kev')
                    return subprocess.CompletedProcess(argv, 0, 'decoded' if argv[0] == str(printer) else '', '')
                with mock.patch('qtc.targets.subprocess.run', side_effect=run) as call:
                    self.assertEqual(target.trace(ws, 2), 'decoded')
                opts = target._opts
                self.assertEqual([c.args[0] for c in call.call_args_list], [
                    ['/usr/bin/ssh', *opts('-p'), 'root@127.0.0.1', '--', 'mkdir -p /tmp/qtc'],
                    ['/usr/bin/ssh', *opts('-p'), 'root@127.0.0.1', '--', 'tracelogger -n 0 -s 2 -f /tmp/qtc/trace.kev'],
                    ['/usr/bin/scp', *opts('-P'), 'root@127.0.0.1:/tmp/qtc/trace.kev', str(local)],
                    [str(printer), '-f', str(local)],
                ])
                for c in call.call_args_list:
                    self.assertFalse(c.kwargs['shell'])
                    self.assertEqual(c.kwargs['env'], safe_child_env())
                self.assertEqual(call.call_args_list[-1].kwargs['timeout'], 60)

    def test_missing_host_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); key = root / 'key'; key.touch(); known = root / 'known'; known.touch()
            with mock.patch('qtc.targets.shutil.which', side_effect=['ssh', 'scp']):
                target = SshTarget(SshConfig(2222, 'root', key, known))
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertIn('QNX_HOST is not set', target.trace(Workspace(root / 'ws'), 2))
            with mock.patch.dict(os.environ, {'QNX_HOST': str(root)}):
                self.assertIn('traceprinter is missing', target.trace(Workspace(root / 'ws'), 2))

    def test_oversized_download_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); key = root / 'key'; key.touch(); known = root / 'known'; known.touch()
            printer = root / 'usr/bin/traceprinter'; printer.parent.mkdir(parents=True); printer.touch()
            ws = Workspace(root / 'ws')
            with mock.patch('qtc.targets.shutil.which', side_effect=['ssh', 'scp']):
                target = SshTarget(SshConfig(2222, 'root', key, known))
            def run(argv, **kwargs):
                if argv[0] == 'scp':
                    with ws.path('traces/trace.kev').open('wb') as f:
                        f.truncate(MAX_TRACE_FILE_BYTES + 1)
                return subprocess.CompletedProcess(argv, 0, '', '')
            with mock.patch.dict(os.environ, {'QNX_HOST': str(root)}), mock.patch('qtc.targets.subprocess.run', side_effect=run) as call:
                self.assertIn('size limit', target.trace(ws, 2))
                self.assertEqual(call.call_count, 3)
                self.assertFalse(ws.path('traces/trace.kev').exists())
