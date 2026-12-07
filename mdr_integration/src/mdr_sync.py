import yaml
import json
import time
import re
import logging
from typing import Optional, Dict, Any, List, Union

from src.atomic_file import write_atomic
from src.mdr_api import MDRConsole

class MDRSync():

    IPV4_RE = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    IPV6_RE = r'(?:[a-fA-F0-9]{1,4}:){7}(?:[a-fA-F0-9]{1,4})'

    def __init__(self, config: Dict[str, Any]) -> None:
        api_url = config.get('api_url')
        client_id = config.get('client_id')
        ssl_cert = config.get('ssl_cert', False)
        self.timeout = config['mdr_sync'].get('timeout', 60)
        self.incident_timeout = config['mdr_sync']['modules']['incident'].get('timeout', 60)
        self.asset_timeout = config['mdr_sync']['modules']['asset'].get('timeout', 10800)
        self.timeout = 10  # default value for infinite loop
        self.data_dir = config.get('data_dir', 'data')
        self.token_dir = config.get('token_dir', 'conf')
        self.access_token = self.update_access_token()
        self.incident_filter = config['mdr_sync']['modules']['incident'].get('filter')
        self.asset_filter = config['mdr_sync']['modules']['asset'].get('filter')
        self.download_attachments_size_limit = config['mdr_sync']['modules']['incident'].get('download_attachments_size_limit')
        self.exclude_author = config['mdr_sync']['modules']['incident'].get('exclude_author')
        self.mdr = MDRConsole(api_url = api_url, client_id = client_id, access_token = self.access_token, ssl_cert = ssl_cert)
        self.max_incidents_at_time = int(config['mdr_sync']['modules']['incident'].get('max_incidents_at_time', 10))
        if self.max_incidents_at_time < 1:
            raise ValueError("max_incidents_at_time must be positive")
        self.enable_incident = config['mdr_sync']['modules']['incident'].get('enable', False)
        self.enable_asset = config['mdr_sync']['modules']['asset'].get('enable', False)
        self.asset_output_format = config['mdr_sync']['modules']['asset'].get('output_format', 'json')
    

    def update_access_token(self) -> str:
        with open(f'{self.token_dir}/.access_token', 'r') as f:
            access_token = f.read().strip()
        return access_token


    def get_last_check(self):
        try:
            with open(f'{self.token_dir}/.last_check', encoding='utf-8') as checkpoint:
                value = checkpoint.read().strip()
        except FileNotFoundError:
            value = ''
        state = json.loads(value) if value else 0
        if isinstance(state, int):
            return {'timestamp': state + 1, 'incident_ids': [], 'history_since': state}
        return state

    def pending_incidents(self, query, timestamp, incident_ids):
        page_size = min(self.max_incidents_at_time, 100)
        incident_query = dict(query, min_update_time=timestamp)
        paging = {'page_size': page_size, 'sort': 'update_time:asc'}
        first_page = self.mdr.get_incidents_list(page=1, **paging, **incident_query)
        pending = [
            incident for incident in first_page
            if incident['update_time'] != timestamp or incident['incident_id'] not in incident_ids
        ]
        if pending or len(first_page) < page_size:
            return pending

        # Offset pagination is confined to one timestamp. A record that moves
        # out of this bucket cannot shift the offsets of later timestamps.
        bucket = dict(incident_query, max_update_time=timestamp)
        expected = self.mdr.get_incidents_count(**bucket)['count']
        records = {}
        for offset in range(0, expected, page_size):
            page = self.mdr.get_incidents_list(
                page=offset // page_size + 1, **paging, **bucket
            )
            if any(incident['update_time'] != timestamp for incident in page):
                raise ValueError('MDR returned an incident outside the timestamp bucket')
            records.update((incident['incident_id'], incident) for incident in page)
        if len(records) != expected or self.mdr.get_incidents_count(**bucket)['count'] != expected:
            raise RuntimeError('MDR timestamp bucket changed during paging; will retry')
        pending = [incident for key, incident in records.items() if key not in incident_ids]
        if pending:
            return pending
        if incident_query.get('max_update_time', timestamp + 1) <= timestamp:
            return []
        incident_query['min_update_time'] = timestamp + 1
        return self.mdr.get_incidents_list(page=1, **paging, **incident_query)

    def get_incidents(self):
        state = self.get_last_check()
        timestamp = state['timestamp']
        incident_ids = set(state['incident_ids'])
        # Keep the same history lower bound until the current backlog is drained.
        history_since = state['history_since']
        query = dict(self.incident_filter or {})
        configured_minimum = query.pop('min_update_time', 1)
        if configured_minimum > timestamp:
            timestamp = configured_minimum
            incident_ids.clear()
        if query.get('max_update_time', timestamp) < timestamp:
            return
        # Paging and ordering belong to the cursor, not the configured filter.
        for field in ('page', 'page_size', 'sort'):
            query.pop(field, None)
        processed = 0

        try:
            while processed < self.max_incidents_at_time:
                incidents = self.pending_incidents(query, timestamp, incident_ids)
                if not incidents:
                    if processed or timestamp - 1 > history_since:
                        write_atomic(f'{self.token_dir}/.last_check', {
                            'timestamp': timestamp,
                            'incident_ids': sorted(incident_ids),
                            'history_since': max(history_since, timestamp - 1),
                        })
                    return
                update_times = [incident['update_time'] for incident in incidents]
                if update_times != sorted(update_times) or update_times[0] < timestamp:
                    raise ValueError('MDR incident list is out of timestamp order')
                for incident in incidents:
                    update_time = incident['update_time']
                    self.parse_incident_updates(incident, history_since)
                    if update_time > timestamp:
                        timestamp = update_time
                        incident_ids.clear()
                    incident_ids.add(incident['incident_id'])
                    write_atomic(f'{self.token_dir}/.last_check', {
                        'timestamp': timestamp,
                        'incident_ids': sorted(incident_ids),
                        'history_since': history_since,
                    })
                    processed += 1
                    if processed == self.max_incidents_at_time:
                        return
        except Exception:
            self.logger.exception('Error while fetching or staging MDR incidents')

    def get_comments(self, incident_id: str) -> Optional[str]:
        fields = ["author_name", "comment_id", "creation_time", "origin", "text", "was_read"]
        comments_list = self.mdr.get_comments_list()


    def download_attachment(self, attachment: Dict[str, Any]) -> None:
        if attachment['file_size'] > self.download_attachments_size_limit:
            return
        attachment_id = attachment['attachment_id']
        filename = attachment['full_name']
        try:
            content = self.mdr.attachments_download(attachment_id = attachment_id)
        except Exception as e:
            self.logger.exception('Error while downloading attachment')
            return
        with open(f'{self.data_dir}/files/{attachment_id}_{filename}', 'wb') as f:
            f.write(content)
            self.logger.info(f'file {filename} has been written to {self.data_dir}/files/{attachment_id}_{filename}')

    def incident_history(self, incident_id: str, min_record_time: int, max_record_time: int) -> List[Dict[str, Any]]:
        history = []
        page = 1
        while True:
            records = self.mdr.get_incidents_history(
                entity_type_page_size=100,
                ignore_self=True,
                incident_id=incident_id,
                min_record_time=max(1, min_record_time),
                max_record_time=max_record_time,
                page=page,
            )
            if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
                raise ValueError('MDR incident history must contain a list of objects')
            # Page size applies per entity type, so a short page can have a successor.
            if not records:
                return history
            history.extend(records)
            page += 1

    def parse_incident_updates(self, incident_data: Dict[str, Any], last_check: int) -> None:
        incident_id = incident_data['incident_id']
        incident_number = incident_data['incident_number']
        creation_time = incident_data['creation_time']
        update_time = incident_data['update_time']
        incident_data = incident_data.copy()
        attachments = incident_data.pop('attachments', []) or []
        comments = incident_data.pop('comments', []) or []
        responses = incident_data.pop('responses', []) or []
        history = self.incident_history(incident_id, last_check, update_time)
        file_id = str(incident_id).encode('utf-8').hex()
        # Check if it's the new incident
        if creation_time == update_time or creation_time > last_check:
            self.logger.info(f'new incident found. incident_id = {incident_id}, creation_time = {creation_time}')
            self.push_updates(f'new_incident_{file_id}', creation_time, incident_data)
        # Check if there is any updates of incident
        if update_time > last_check:
            self.logger.info(f'incident update found. incident_id = {incident_id}, update_time = {update_time}')
            self.push_updates(f'update_incident_{file_id}', update_time, incident_data)
            self.logger.info(f'incident update details found. incident_id = {incident_id}, incident_nymber = {str(incident_number)}, update_time = {update_time}')
            self.push_updates(f'incident_updates_{incident_number}_{file_id}', update_time, [
                {**record, 'incident_id': incident_id} for record in history
            ])
        # Check updates in attachments
        for attachment in attachments: 
            if attachment['creation_time'] > last_check:  # attachment['was_read'] == False
                self.logger.info(f'new attachment found. incident_id = {incident_id}, filename = {attachment["full_name"]}, creation_time = {attachment["creation_time"]}')
                attachment_creation_time = attachment['creation_time']
                attachment_data = {
                    'incident_id': incident_id, 
                    'attachments': [attachment]
                }
                if re.match(self.exclude_author, attachment['author_name']):
                    continue
                #self.push_updates('new_attachment', attachment_creation_time, attachment_data)
                #self.download_attachment(attachment)
        # Check updates in comments
        for comment in comments: 
            if comment['creation_time'] > last_check:  # comment['was_read'] == False
                self.logger.info(f'new comment found. incident_id = {incident_id}, from = {comment["author_name"]}, creation_time = {comment["creation_time"]}')
                comment_creation_time = comment['creation_time']
                comment_data = {
                    'incident_id': incident_id, 
                    'comments': [comment]
                }
                if re.match(self.exclude_author, comment['author_name']):
                    continue
                #self.push_updates('new_comment', comment_creation_time, comment_data)
        # Check updates in responses
        for response in responses:
            if response['creation_time'] > last_check:  # response['was_read'] == False 
                self.logger.info(f'new response found. incident_id = {incident_id}, creation_time = {response["creation_time"]}')
                response_creation_time = response['creation_time']
                response_data = {
                    'incident_id': incident_id, 
                    'responses': [response]
                }
                #self.push_updates('new_response', response_creation_time, response_data)


    def get_assets(self):
        
        # get count of assets by filter
        kwargs = {}
        try:
            assets_count = self.mdr.get_assets_count(**kwargs)['count']
            self.logger.debug(f'MDR assets count = {str(assets_count)}')
        except Exception as e:
            self.logger.exception('Error while getting assets count')
            return
        
        if not isinstance(assets_count, int):
            self.logger.exception(f'Error while getting assets count: {str(assets_count)}')
            return

        # get asset list
        page_size = 1000  # default value
        first_page = 1  # default value
        page_total = - ( -assets_count // page_size )  # round up
        kwargs = {
            'page_size': page_size,
            'page': first_page,
            **self.asset_filter
        }
        assets = []
        for page in range(first_page, page_total+1):
            try:
                kwargs['page'] = page
                asset_list = self.mdr.get_assets_list(**kwargs)
                assets.extend(asset_list)
                self.logger.debug(f'MDR assets list has been recieved, count = {str(len(asset_list))}')
            except Exception as e:
                self.logger.exception('Error while getting assets list')
                return
        self.parse_assets(assets)
        return


    def parse_assets(self, assets_list):
        assets = []
        for asset in assets_list:
            if self.asset_output_format == 'csv':

                def merge_network_interface_data(asset_network_interfaces, param_name):
                    if param_name in ['ipv4', 'ipv6']:
                        match = {
                            'ipv4': self.IPV4_RE,
                            'ipv6': self.IPV6_RE
                        }
                        ips = []
                        for interface in asset_network_interfaces:
                            ips.extend([ ip for ip in interface['ip'].split('|') if re.match(match[param_name], ip) ])
                        return '|'.join(ips)
                    return '|'.join([ interface[param_name] for interface in asset_network_interfaces if interface[param_name] ])
                
                network_interfaces = {
                    'network_interfaces_dsc':   merge_network_interface_data(asset['network_interfaces'], 'dsc'),
                    'network_interfaces_dnsd':  merge_network_interface_data(asset['network_interfaces'], 'dnsd'),
                    'network_interfaces_defg':  merge_network_interface_data(asset['network_interfaces'], 'defg'),
                    'network_interfaces_mac':   merge_network_interface_data(asset['network_interfaces'], 'mac'),
                    'network_interfaces_ipcm':  merge_network_interface_data(asset['network_interfaces'], 'ipcm'),
                    'network_interfaces_ipv4':  merge_network_interface_data(asset['network_interfaces'], 'ipv4'),
                    'network_interfaces_ipv6':  merge_network_interface_data(asset['network_interfaces'], 'ipv6')
                }

            elif self.asset_output_format == 'json':
                network_interfaces = {
                    'network_interfaces': asset['network_interfaces']
                }
            else:
                raise KeyError(f'{self.asset_output_format} is not correct format: "json" or "csv" are only allowed')
            assets.append({
                'asset_id': asset['asset_id'],
                'host_name': asset['host_name'],
                'domain': asset['domain'],
                'first_seen': asset['first_seen'],
                'last_seen': asset['last_seen'],
                'os_version': asset['os_version'],
                'installed_product_info': asset['installed_product_info'],
                'ksc_host_id': asset['ksc_host_id'],
                'tenant_name': asset['tenant_name'],
                'isolation': asset['isolation'],
                'status': asset['status'],
                'status_reasons': '|'.join(asset['status_reasons']),
                **network_interfaces
            })

        if self.asset_output_format == 'csv':
            headers = ['asset_id','host_name','domain','first_seen','last_seen','os_version','installed_product_info','ksc_host_id','tenant_name','isolation','status','status_reasons','network_interfaces_dsc','network_interfaces_dnsd','network_interfaces_defg','network_interfaces_mac','network_interfaces_ipcm','network_interfaces_ipv4','network_interfaces_ipv6']
            assets_tmp = ';'.join(headers)
            for asset in assets:
                assets_tmp += '\n'
                assets_tmp += ';'.join([ f'"{asset[header]}"' for header in headers ])
            assets = assets_tmp
        #asset_import_time = int(time.time()*1000)
        asset_import_time = 0
        self.push_updates(update_type = 'asset_export', timestamp = asset_import_time, data = assets, file_extension = self.asset_output_format)


    def push_updates(self, update_type: str, timestamp: int, data: Dict[str, Any], file_extension: str = 'json') -> None:
        timestamp = str(timestamp)
        filename = f'{timestamp}_{update_type}.{file_extension}'
        write_atomic(f'{self.data_dir}/{filename}', data, text=file_extension == 'csv')
        self.logger.info(f'An update has been written to {filename}')


    def run(self, logging_queue, logging_configurer):
        logging_configurer(logging_queue)
        self.logger = logging.getLogger(__name__)
        self.logger.info('started')
        incident_timeout_cur = 0
        asset_timeout_cur = 0
        while True:
            
            if self.enable_incident and incident_timeout_cur <= 0:
                self.logger.info('getting incident updates from MDR..')
                self.mdr.access_token = self.update_access_token()
                self.get_incidents()
                self.logger.info('getting incident updates has been finished')
                incident_timeout_cur = self.incident_timeout

            if self.enable_asset and asset_timeout_cur <= 0:
                self.logger.info('getting assets from MDR..')
                self.mdr.access_token = self.update_access_token()
                self.get_assets()
                self.logger.info('getting assets has been finished')
                asset_timeout_cur = self.asset_timeout
            
            incident_timeout_cur = incident_timeout_cur - self.timeout
            asset_timeout_cur = asset_timeout_cur - self.timeout
            time.sleep(self.timeout)
