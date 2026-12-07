import logging
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import jwt
import requests

from src.kuma_api import KUMA_API
from src.mdr_api import MDRConsole
from src.token_updater import TokenUpdater


class TokenUpdaterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.access = self.root / '.access_token'
        self.refresh = self.root / '.refresh_token'
        self.refresh.write_text('current-refresh')
        self.worker = TokenUpdater({'token_dir': directory.name, 'token_updater': {}})
        self.worker.logger = logging.getLogger(__name__)
        self.worker.mdr = Mock()

    def test_refresh_timeout_preserves_valid_token_and_recovers(self):
        original = jwt.encode({'exp': int(time.time()) + 120}, 'a' * 32, algorithm='HS256')
        self.access.write_text(original)
        self.worker.mdr.get_access_token.side_effect = [
            requests.Timeout, ('new-access', 'rotated-refresh'),
        ]
        with self.assertLogs(level='WARNING'):
            self.assertFalse(self.worker.refresh_if_needed())
        self.assertEqual(self.access.read_text(), original)
        self.assertEqual(self.refresh.read_text(), 'current-refresh')
        self.assertTrue(self.worker.refresh_if_needed())
        self.assertEqual(self.access.read_text(), 'new-access')
        self.assertEqual(self.refresh.read_text(), 'rotated-refresh')

    def test_invalid_access_metadata_allows_renewal(self):
        self.access.write_text('malformed')
        self.worker.mdr.get_access_token.return_value = ('new-access', 'rotated-refresh')
        self.assertTrue(self.worker.refresh_if_needed())
        self.assertEqual(self.access.read_text(), 'new-access')

    def test_atomic_replace_failure_preserves_existing_files(self):
        self.access.write_text('old-access')
        self.worker.mdr.get_access_token.return_value = ('new-access', 'rotated-refresh')
        with patch('src.atomic_file.os.replace', side_effect=OSError), self.assertLogs(level='WARNING'):
            self.assertFalse(self.worker.refresh_if_needed())
        self.assertEqual(self.access.read_text(), 'old-access')
        self.assertEqual(self.refresh.read_text(), 'current-refresh')
        self.assertCountEqual(list(self.root.iterdir()), [self.access, self.refresh])


class HttpTimeoutTests(unittest.TestCase):
    def test_mdr_requests_have_connect_and_read_timeouts(self):
        console = MDRConsole('https://example.invalid', 'test', access_token='test-token')
        with patch('src.mdr_api.requests.post') as post:
            post.return_value.status_code = 200
            console.get_incidents_list()
        self.assertEqual(post.call_args.kwargs['timeout'], (5, 30))

    def test_kuma_requests_have_connect_and_read_timeouts(self):
        api = KUMA_API('https://example.invalid', 'test', True)
        api.session = Mock()
        api.get_incidents({})
        api.create_incident({})
        api.create_incident_comment({})
        for call in [*api.session.get.call_args_list, *api.session.post.call_args_list]:
            self.assertEqual(call.kwargs['timeout'], (5, 30))
