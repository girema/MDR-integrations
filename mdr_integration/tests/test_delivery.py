import json
import logging
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from src.integration_event_sender import EventSender
from src.mdr_sync import MDRSync
from src.integration_kuma import KUMA


class IncidentSyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cursor = self.root / '.last_check'
        self.cursor.write_text('100')
        self.incidents = [
            {
                'incident_id': f'id-{number}',
                'incident_number': number,
                'creation_time': 101 + min(number, 9),
                'update_time': 101 + min(number, 9),
            }
            for number in range(11)
        ]
        self.mdr = Mock()
        self.mdr.get_incidents_list.side_effect = self.list_incidents
        self.mdr.get_incidents_history.return_value = []

    def list_incidents(self, *, page, page_size, min_update_time, sort):
        self.assertEqual(sort, 'update_time:asc')
        matches = [
            incident for incident in self.incidents
            if incident['update_time'] >= min_update_time
        ]
        start = (page - 1) * page_size
        return matches[start:start + page_size]

    def make_sync(self):
        sync = MDRSync({
            'token_dir': str(self.root),
            'data_dir': str(self.root),
            'api_url': 'https://example.invalid',
            'client_id': 'test',
            'mdr_sync': {'modules': {'incident': {'max_incidents_at_time': 10}, 'asset': {}}},
        })
        sync.mdr = self.mdr
        sync.logger = logging.getLogger(__name__)
        return sync

    def test_backlog_and_timestamp_tie_survive_restart(self):
        (self.root / '.access_token').touch()
        self.make_sync().get_incidents()
        self.assertEqual(len(list(self.root.glob('*_new_incident_*.json'))), 10)
        self.make_sync().get_incidents()
        self.make_sync().get_incidents()
        files = list(self.root.glob('*_new_incident_*.json'))
        self.assertEqual(len(files), 11)
        self.assertEqual(
            {json.loads(path.read_text())['incident_id'] for path in files},
            {incident['incident_id'] for incident in self.incidents},
        )
        self.assertEqual(self.mdr.get_incidents_history.call_count, 11)

    def test_history_failure_keeps_existing_cursor(self):
        (self.root / '.access_token').touch()
        self.mdr.get_incidents_history.side_effect = TimeoutError
        with self.assertLogs(level='ERROR'):
            self.make_sync().get_incidents()
        self.assertEqual(self.cursor.read_text(), '100')
        self.assertEqual(list(self.root.glob('*.json')), [])


class EventSenderTests(unittest.TestCase):
    def test_tcp_uses_complete_writes(self):
        sender = EventSender.__new__(EventSender)
        sender.server_address = ('127.0.0.1', 515)
        connection = Mock()

        sender.send_TCP(connection, ['incident'])

        connection.connect.assert_called_once_with(sender.server_address)
        connection.sendall.assert_called_once_with(b'incident\n')
        connection.send.assert_not_called()

    def test_tcp_sends_complete_newline_delimited_events(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(2)
            sender = EventSender.__new__(EventSender)
            sender.server_address = listener.getsockname()
            with socket.socket() as client:
                client.settimeout(2)
                sender.send_TCP(client, ['incident', 'follow-up ✓'])
            connection, _ = listener.accept()
            with connection, connection.makefile('rb') as stream:
                connection.settimeout(2)
                self.assertEqual(stream.read(), 'incident\nfollow-up ✓\n'.encode())


class KumaUpdateTests(unittest.TestCase):
    def test_timestamp_ties_keep_each_update_in_input_order(self):
        kuma = KUMA.__new__(KUMA)
        kuma.update_incident_details = Mock(return_value=True)
        kuma.update_incident_comment = Mock(return_value=True)
        first, second = {'text': 'first'}, {'text': 'second'}
        self.assertTrue(kuma.update_incident([
            {'changed_at': 2, 'entity': {'incident_comment': first}},
            {'changed_at': 2, 'entity': {'incident_comment': second}},
            {'changed_at': 1, 'entity': {'incident_details': {'incident_number': 42}}},
        ]))
        self.assertEqual(
            [call.args for call in kuma.update_incident_comment.call_args_list],
            [(first, 42), (second, 42)],
        )


class SyslogFormattingTests(unittest.TestCase):
    def make_sender(self, directory, event_format='cef'):
        sender = EventSender({
            'token_dir': str(directory),
            'data_dir': str(directory),
            'event_sender': {
                'destination_host': '127.0.0.1',
                'destination_port': 515,
                'format': event_format,
                'modules': {'incident': {'enable': True}, 'asset': {}},
            },
        })
        sender.logger = logging.getLogger(__name__)
        sender.send_to = Mock()
        return sender

    def test_incident_and_follow_up_share_id_in_each_format(self):
        with tempfile.TemporaryDirectory() as directory:
            for event_format in ('raw', 'cef', 'leef'):
                with self.subTest(event_format=event_format):
                    sender = self.make_sender(directory, event_format)
                    for kind in ('incident_comment', 'incident_response', 'incident_attachment'):
                        follow_up = {'entity': {kind: {}}}
                        update = sender.build_event(follow_up, 'incident_updates', 'parent')
                        initial = sender.build_event({'incident_id': 'parent'}, 'new_incident')
                        for message in (initial, update):
                            if event_format == 'raw':
                                self.assertEqual(json.loads(message)['incident_id'], 'parent')
                            else:
                                self.assertIn('inc_id=parent', message)
                        self.assertNotIn('incident_id', follow_up)

    def test_malformed_record_stays_pending_without_resending_valid_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '100_incident_updates_42_706172656e74.json'
            valid = {'entity': {'incident_comment': {'text': 'valid'}}}
            path.write_text(json.dumps([valid, {'entity': None}]))
            sender = self.make_sender(directory)
            with self.assertLogs(level='WARNING'):
                sender.process_updates()
            self.assertIn('inc_id=parent', sender.send_to.call_args.args[1][0])
            self.assertNotIn(path.name, sender.processed_files)
            restarted = self.make_sender(directory)
            with self.assertLogs(level='WARNING'):
                restarted.process_updates()
            restarted.send_to.assert_not_called()

            path.write_text(json.dumps([valid, {'entity': {'incident_comment': {'text': 'fixed'}}}]))
            restarted.process_updates()
            messages = restarted.send_to.call_args.args[1]
            self.assertEqual(len(messages), 1)
            self.assertIn('text=fixed', messages[0])
            self.assertIn(path.name, restarted.processed_files)

    def test_legacy_comment_only_file_uses_incident_number(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '100_incident_updates_42.json'
            path.write_text(json.dumps([{'entity': {'incident_comment': {'text': 'legacy'}}}]))
            sender = self.make_sender(directory)
            sender.process_updates()
            self.assertIn('inc_n=42', sender.send_to.call_args.args[1][0])


if __name__ == '__main__':
    unittest.main()
