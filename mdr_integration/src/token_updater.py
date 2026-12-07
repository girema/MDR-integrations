import logging
import time
from typing import Any, Dict

import jwt
from requests import RequestException

from src.atomic_file import write_atomic
from src.mdr_api import MDRConsole


class TokenUpdater:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.timeout = config['token_updater'].get('timeout', 600)
        self.token_dir = config.get('token_dir', 'conf')
        self.mdr = MDRConsole(
            api_url=config.get('api_url'),
            client_id=config.get('client_id'),
            ssl_cert=config.get('ssl_cert'),
        )

    def run(self, logging_queue, logging_configurer) -> None:
        logging_configurer(logging_queue)
        self.logger = logging.getLogger(__name__)
        self.logger.info('started')
        while True:
            if self.refresh_if_needed():
                time.sleep(self.timeout)
            else:
                time.sleep(min(self.timeout, 30))

    def read_token(self, name):
        try:
            with open(f'{self.token_dir}/.{name}_token', encoding='utf-8') as token_file:
                return token_file.read().strip()
        except FileNotFoundError:
            return ''

    @staticmethod
    def expiration(token):
        # The server validates the token. This only reads its refresh schedule.
        try:
            expires = jwt.decode(token, options={'verify_signature': False}).get('exp')
            return float(expires)
        except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError):
            return 0

    def refresh_if_needed(self):
        try:
            if self.expiration(self.read_token('access')) > time.time() + self.timeout:
                return True
            current_refresh_token = self.read_token('refresh')
            if not current_refresh_token:
                self.logger.error('Missing MDR refresh token in %s/.refresh_token', self.token_dir)
                return False
            access_token, refresh_token = self.mdr.get_access_token(current_refresh_token)
            if not isinstance(access_token, str) or not access_token.strip():
                raise ValueError('empty access token')
            if not isinstance(refresh_token, str) or not refresh_token.strip():
                raise ValueError('empty refresh token')

            # Persist the rotated credential first so a restart can renew access.
            write_atomic(f'{self.token_dir}/.refresh_token', refresh_token, text=True)
            write_atomic(f'{self.token_dir}/.access_token', access_token, text=True)
        except (RequestException, OSError, TypeError, ValueError, KeyError) as error:
            self.logger.warning('MDR token refresh failed (%s); will retry', type(error).__name__)
            return False
        self.logger.info('MDR access token refreshed')
        return True
