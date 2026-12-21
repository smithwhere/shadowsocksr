#!/usr/bin/python
# -*- coding: UTF-8 -*-

import logging
import time
import sys
from server_pool import ServerPool
import traceback
from shadowsocks import common, shell, lru_cache, obfs
from configloader import load_config, get_config
import importloader
import copy
import configloader
import json_store
import threading
import os
import billing_journal

switchrule = None
db_instance = None
_stop_requested = threading.Event()


class _ConfigSnapshot(object):
	pass


def _snapshot_config(config):
	if config is None:
		raise ValueError('no valid API configuration was loaded')
	snapshot = _ConfigSnapshot()
	for name in dir(config):
		if not name.startswith('__'):
			value = getattr(config, name)
			try:
				value = copy.deepcopy(value)
			except (TypeError, ValueError):
				pass
			setattr(snapshot, name, value)
	return snapshot

class TransferBase(object):
	def __init__(self):
		import threading
		self.event = threading.Event()
		self.key_list = ['port', 'u', 'd', 'transfer_enable', 'passwd', 'enable']
		self.last_get_transfer = {} #上一次的实际流量
		self.last_update_transfer = {} #上一次更新到的流量（小于等于实际流量）
		self.force_update_transfer = set() #强制推入数据库的ID
		self._removed_users = set() # removals confirmed by a successful user snapshot
		self.port_uid_table = {} #端口到uid的映射（仅v3以上有用）
		self.onlineuser_cache = lru_cache.LRUCache(timeout=60*30) #用户在线状态记录
		self.pull_ok = False #记录是否已经拉出过数据
		self.mu_ports = {}
		self._billing_backend = None
		self._billing_journal = None
		self._billing_settings = None
		self._billing_identities = {}
		self._billing_rebased = {}
		self._billing_snapshot_loaded = False

	def load_cfg(self):
		pass

	def _billing_configuration(self):
		config = get_config()
		enabled = getattr(config, 'BILLING_DURABLE', True)
		if type(enabled) is not bool:
			raise ValueError('BILLING_DURABLE must be True or False')
		if not enabled:
			return (False, None, None)
		if self._billing_backend == 'json':
			config_path = json_store.canonical_path(config.MUDB_FILE)
			target = {'backend': 'json', 'path': config_path}
		elif self._billing_backend == 'mysql':
			config_path = json_store.canonical_path(config.MYSQL_CONFIG)
			target = {'backend': 'mysql', 'host': self.cfg['host'],
				'port': self.cfg['port'], 'db': self.cfg['db'],
				'node_id': self.cfg.get('node_id', 0)}
		else:
			return (False, None, None)
		path = getattr(config, 'BILLING_JOURNAL', None) or config_path + '.billing.sqlite3'
		return (True, json_store.canonical_path(path), target)

	def configure_billing_journal(self):
		"""Enable production durability before the relay pool starts.

		Concrete backends register themselves in their constructors. Abstract
		TransferBase users and direct legacy update_all_user callers keep their
		existing interface; the production thread always calls this method.
		"""
		if self._billing_backend is None:
			return
		settings = self._billing_configuration()
		if self._billing_settings is not None:
			if settings != self._billing_settings:
				raise ValueError('billing backend, journal path and durability mode require a restart')
			return
		if not settings[0]:
			logging.warning('BILLING_DURABLE=False: legacy billing can lose pending traffic '
				'after a crash or duplicate traffic after an ambiguous database commit')
			self._billing_settings = settings
			return
		journal = billing_journal.BillingJournal(settings[1], settings[2])
		try:
			self._validate_billing_backend()
		except BaseException:
			journal.close()
			raise
		self._billing_journal = journal
		self._billing_settings = settings
		self.force_update_transfer.update(journal.pending_users())
		logging.info('durable billing journal enabled: %s', settings[1])

	def check_billing_configuration(self):
		if self._billing_settings is not None and self._billing_configuration() != self._billing_settings:
			raise ValueError('billing backend, journal path and durability mode require a restart')

	def _validate_billing_backend(self):
		pass

	def close_billing_journal(self):
		if self._billing_journal is not None:
			self._billing_journal.close()
			self._billing_journal = None

	def _accept_billing_rows(self, rows):
		if self._billing_journal is None:
			return
		identities = {}
		locations = {}
		for row in rows:
			port = row['port']
			identity = row.get(billing_journal.IDENTITY_KEY)
			if port in identities or identity in locations or not billing_journal.valid_identity(identity):
				raise ValueError('durable billing requires unique ports and valid account identity tokens')
			identities[port] = identity
			locations[identity] = port
		# End the old identity before a replacement can accept traffic, including
		# replacements first observed at the same port without an absent snapshot.
		changed = dict((port, identity) for port, identity in self._billing_identities.items()
			if identities.get(port) != identity)
		moved = dict((port, identity) for port, identity in changed.items() if identity in locations)
		introduced = set()
		new_ports = set(identities).difference(self._billing_identities)
		if self._billing_snapshot_loaded and new_ports:
			pool = ServerPool.get_instance()
			current = pool.get_servers_transfer()
			introduced = set(port for port in new_ports if port in current or
				(hasattr(pool, 'server_is_run') and pool.server_is_run(port)))
		if changed or introduced:
			pool = ServerPool.get_instance()
			for port in set(changed).union(introduced):
				if hasattr(pool, 'cb_del_server'):
					pool.cb_del_server(port)
			if moved:
				# An account that changes ports still owns its unbilled traffic.
				# Freeze its source before taking the final sample. Forwarding can
				# otherwise add an uncheckpointed tail while SQLite is committing.
				if hasattr(pool, 'exclude_retiring_user'):
					for port in moved:
						pool.exclude_retiring_user(port)
				current = pool.get_servers_transfer()
				samples = dict((port, current.get(port, self.last_get_transfer.get(port, [0, 0])))
					for port in moved)
				self._billing_journal.checkpoint(samples, self._billing_identities, self._billing_rebased)
			for port in changed:
				self.forget_user(port, preserve_pending=port in moved)
			for port in introduced:
				# This source was previously non-billable (for example an
				# additional listener). Its history and late tail are not owned by
				# the newly introduced account, even if credentials are unchanged.
				self.forget_user(port, preserve_pending=True)
		self._billing_journal.reconcile(identities)
		if not self._billing_snapshot_loaded:
			# Recovery can move an unsealed sample to the account's new port.
			# Force the reconciled location too, even when its new relay has no
			# current sample and the old SQL batching threshold is not reached.
			self.force_update_transfer.update(self._billing_journal.pending_users())
		for port in identities:
			self.restore_user(port)
		self._billing_identities = identities
		self._billing_snapshot_loaded = True
		self.force_update_transfer.update(locations[identity] for identity in moved.values())

	def _push_durable_billing(self):
		pool = ServerPool.get_instance()
		current = pool.get_servers_transfer()
		if hasattr(pool, 'get_force_transfer_users'):
			self.force_update_transfer.update(pool.get_force_transfer_users())
		self.force_update_transfer.difference_update(self._removed_users)
		if hasattr(pool, 'acknowledge_transfer_users'):
			pool.acknowledge_transfer_users(self._removed_users)
		samples = {}
		for user in set(current).union(self.force_update_transfer):
			if user in self._removed_users or user not in self._billing_identities:
				continue
			previous = self.last_get_transfer.get(user, [0, 0])
			sample = list(current.get(user, previous))
			if sum(sample) > sum(previous):
				self.onlineuser_cache[user] = sum(sample)
			self.last_get_transfer[user] = sample
			samples[user] = sample
		self.onlineuser_cache.sweep()
		journal = self._billing_journal
		journal.checkpoint(samples, self._billing_identities, self._billing_rebased)
		# Always replay the oldest immutable batch before sealing newer traffic.
		batch = journal.next_batch()
		had_batch = batch is not None
		if batch is not None:
			self._apply_billing_batch(batch)
			journal.acknowledge(batch)
		waiting = journal.waiting()
		selected = []
		for user, pending in waiting.items():
			if self._billing_backend == 'mysql':
				threshold = 1024 * (2048 - self.user_pass.get(user, 0) * 64)
				if pending['u'] + pending['d'] < threshold and user not in self.force_update_transfer:
					self.user_pass[user] = self.user_pass.get(user, 0) + 1
					continue
			selected.append(user)
		rate = self.cfg['transfer_mul'] if self._billing_backend == 'mysql' else 1.0
		node = self.cfg.get('node_id') if self._billing_backend == 'mysql' else None
		batch = journal.seal(selected, rate, node, self.port_uid_table)
		if batch is not None:
			had_batch = True
			self._apply_billing_batch(batch)
			journal.acknowledge(batch)
		pending_users = journal.pending_users()
		for user in set(self.last_get_transfer).union(self.force_update_transfer):
			if user not in pending_users:
				if user in self.last_get_transfer:
					self.last_update_transfer[user] = list(self.last_get_transfer[user])
				if hasattr(self, 'user_pass'):
					self.user_pass.pop(user, None)
				if user in self.force_update_transfer:
					self._acknowledge_forced_user(user, current)
		if not had_batch and hasattr(self, '_billing_idle_telemetry'):
			try:
				self._billing_idle_telemetry()
			except Exception as error:
				logging.warning('node statistics update failed: %s', error)

	def push_db_all_user(self):
		if self.pull_ok is False:
			return
		if self._billing_journal is not None:
			return self._push_durable_billing()
		pool = ServerPool.get_instance()
		current = pool.get_servers_transfer()
		if hasattr(pool, 'get_force_transfer_users'):
			self.force_update_transfer.update(pool.get_force_transfer_users())
		self.force_update_transfer.difference_update(self._removed_users)
		if hasattr(pool, 'acknowledge_transfer_users'):
			pool.acknowledge_transfer_users(self._removed_users)
		deltas = {}
		users = set(current)
		users.update(self.force_update_transfer)
		for user in users:
			if user in self._removed_users:
				continue
			previous = self.last_get_transfer.get(user, [0, 0])
			sample = list(current.get(user, previous))
			if sum(sample) > sum(previous):
				self.onlineuser_cache[user] = sum(sample)
			# Pool totals include live, retiring and retired sources, so this
			# baseline never changes meaning when an individual listener resets.
			self.last_get_transfer[user] = sample
			last = self.last_update_transfer.get(user, [0, 0])
			delta = [max(0, sample[0] - last[0]), max(0, sample[1] - last[1])]
			if sum(delta) > 0:
				deltas[user] = delta
			elif user in self.force_update_transfer:
				self._acknowledge_forced_user(user, current)
		self.onlineuser_cache.sweep()
		updated = self.update_all_user(deltas)
		for user, delta in updated.items():
			last = self.last_update_transfer.get(user, [0, 0])
			self.last_update_transfer[user] = [last[0] + delta[0], last[1] + delta[1]]
			if (user in self.force_update_transfer and
				self.last_update_transfer[user] == self.last_get_transfer[user]):
				self._acknowledge_forced_user(user, current)

	def _acknowledge_forced_user(self, user, current):
		self.force_update_transfer.discard(user)
		pool = ServerPool.get_instance()
		if hasattr(pool, 'acknowledge_transfer_users'):
			pool.acknowledge_transfer_users((user,))
		if user not in current:
			self.last_get_transfer.pop(user, None)
			self.last_update_transfer.pop(user, None)

	def queue_port_transfer(self, port, current=None):
		"""Force the users of a closing source, including shared listeners."""
		pool = ServerPool.get_instance()
		if current is None:
			current = pool.get_servers_transfer() if hasattr(pool, 'get_servers_transfer') else {}
		if hasattr(pool, 'get_server_users_transfer'):
			users = pool.get_server_users_transfer(port).keys()
		else:
			users = (port,) if port not in self.mu_ports else ()
		for user in users:
			if user in self._removed_users:
				continue
			if user in current:
				self.last_get_transfer[user] = list(current[user])
			if user in self.last_get_transfer:
				self.force_update_transfer.add(user)

	def flush_all_user(self):
		current = ServerPool.get_instance().get_servers_transfer()
		self.force_update_transfer.update(set(current).difference(self._removed_users))
		if self._billing_journal is not None:
			self.force_update_transfer.update(self._billing_journal.pending_users())
		self.push_db_all_user()
		pending = self._billing_journal.pending_users() if self._billing_journal is not None else set()
		if self.force_update_transfer or pending:
			raise RuntimeError('final traffic flush failed; uncommitted counters retained for users %s' %
				sorted(self.force_update_transfer.union(pending)))

	def forget_user(self, user, preserve_pending=False):
		"""Discard billing only after a successful snapshot confirms deletion."""
		if self._billing_journal is not None and not preserve_pending:
			self._billing_journal.forget(user, self._billing_identities.get(user))
		self._removed_users.add(user)
		self._billing_rebased.pop(user, None)
		self.force_update_transfer.discard(user)
		self.last_get_transfer.pop(user, None)
		self.last_update_transfer.pop(user, None)
		pool = ServerPool.get_instance()
		if hasattr(pool, 'exclude_retiring_user'):
			pool.exclude_retiring_user(user)
		if hasattr(pool, 'acknowledge_transfer_users'):
			pool.acknowledge_transfer_users((user,))

	def restore_user(self, user):
		if user in self._removed_users:
			# Old retiring sources were frozen for this ID at confirmed deletion.
			# A reused ID starts after those totals, including across late closes.
			pool = ServerPool.get_instance()
			if hasattr(pool, 'exclude_retiring_user'):
				# Shared listeners may have retired after the user row was removed.
				pool.exclude_retiring_user(user)
			current = pool.get_servers_transfer() if hasattr(pool, 'get_servers_transfer') else {}
			baseline = list(current.get(user, [0, 0]))
			self.last_get_transfer[user] = baseline
			self.last_update_transfer[user] = list(baseline)
			self._billing_rebased[user] = list(baseline)
			self._removed_users.discard(user)

	def del_server_out_of_bound_safe(self, last_rows, rows):
		#停止超流量的服务
		#启动没超流量的服务
		try:
			switchrule = importloader.load('switchrule')
		except Exception as e:
			logging.error('load switchrule.py fail')
		cur_servers = {}
		new_servers = {}
		allow_users = {}
		mu_servers  = {}
		config = shell.get_config(False)
		previous_identities = dict((row['port'], self._account_identity(row)) for row in last_rows)
		for row in rows:
			try:
				allow = switchrule.isTurnOn(row) and row['enable'] == 1 and row['u'] + row['d'] < row['transfer_enable']
			except Exception as e:
				allow = False

			port = row['port']
			if (self._billing_journal is None and port in previous_identities and
				previous_identities[port] != self._account_identity(row)):
				ServerPool.get_instance().cb_del_server(port)
				self.forget_user(port)
			self.restore_user(port)
			passwd = common.to_bytes(row['passwd'])
			if hasattr(passwd, 'encode'):
				passwd = passwd.encode('utf-8')
			cfg = {'password': passwd}
			if 'id' in row:
				self.port_uid_table[row['port']] = row['id']

			read_config_keys = ['method', 'obfs', 'obfs_param', 'protocol', 'protocol_param', 'forbidden_ip', 'forbidden_port', 'speed_limit_per_con', 'speed_limit_per_user']
			for name in read_config_keys:
				if name in row and (row[name] or (
					name in ('speed_limit_per_con', 'speed_limit_per_user') and row[name] == 0)):
					cfg[name] = row[name]

			merge_config_keys = ['password'] + read_config_keys
			for name in cfg.keys():
				if hasattr(cfg[name], 'encode'):
					try:
						cfg[name] = cfg[name].encode('utf-8')
					except Exception as e:
						logging.warning('encode cfg key "%s" fail, val "%s"' % (name, cfg[name]))

			if port not in cur_servers:
				cur_servers[port] = passwd
			else:
				logging.error('more than one user use the same port [%s]' % (port,))
				continue

			if 'protocol' in cfg and 'protocol_param' in cfg and common.to_str(cfg['protocol']) in obfs.mu_protocol():
				if '#' in common.to_str(cfg['protocol_param']):
					mu_servers[port] = passwd
					allow = True

			if allow:
				if port not in mu_servers:
					allow_users[port] = cfg

				cfgchange = False
				if port in ServerPool.get_instance().tcp_servers_pool:
					relay = ServerPool.get_instance().tcp_servers_pool[port]
					for name in merge_config_keys:
						if name in cfg and not self.cmp(cfg[name], relay._config[name]):
							cfgchange = True
							break
				if not cfgchange and port in ServerPool.get_instance().tcp_ipv6_servers_pool:
					relay = ServerPool.get_instance().tcp_ipv6_servers_pool[port]
					for name in merge_config_keys:
						if (name in cfg) and ((name not in relay._config) or not self.cmp(cfg[name], relay._config[name])):
							cfgchange = True
							break

			if port in mu_servers:
				if ServerPool.get_instance().server_is_run(port) > 0:
					if cfgchange:
						logging.info('db stop server at port [%s] reason: config changed: %s' % (port, cfg))
						self.queue_port_transfer(port)
						ServerPool.get_instance().cb_del_server(port)
						new_servers[port] = (passwd, cfg)
				else:
					self.new_server(port, passwd, cfg)
			else:
				if ServerPool.get_instance().server_is_run(port) > 0:
					if config['additional_ports_only'] or not allow:
						logging.info('db stop server at port [%s]' % (port,))
						self.queue_port_transfer(port)
						ServerPool.get_instance().cb_del_server(port)
					else:
						if cfgchange:
							logging.info('db stop server at port [%s] reason: config changed: %s' % (port, cfg))
							self.queue_port_transfer(port)
							ServerPool.get_instance().cb_del_server(port)
							new_servers[port] = (passwd, cfg)

				elif not config['additional_ports_only'] and allow and port > 0 and port < 65536 and ServerPool.get_instance().server_run_status(port) is False:
					self.new_server(port, passwd, cfg)

		for row in last_rows:
			if row['port'] in cur_servers:
				pass
			else:
				logging.info('db stop server at port [%s] reason: port not exist' % (row['port']))
				ServerPool.get_instance().cb_del_server(row['port'])
				self.forget_user(row['port'])
				if row['port'] in self.port_uid_table:
					del self.port_uid_table[row['port']]

		if len(new_servers) > 0:
			from shadowsocks import eventloop
			self.event.wait(eventloop.TIMEOUT_PRECISION + eventloop.TIMEOUT_PRECISION / 2)
			for port in new_servers.keys():
				passwd, cfg = new_servers[port]
				self.new_server(port, passwd, cfg)

		logging.debug('db allow users %s \nmu_servers %s' % (allow_users, mu_servers))
		for port in mu_servers:
			ServerPool.get_instance().update_mu_users(port, allow_users)

		self.mu_ports = mu_servers

	@staticmethod
	def _account_identity(row):
		if billing_journal.IDENTITY_KEY in row:
			return ('billing', row[billing_journal.IDENTITY_KEY])
		if 'id' in row:
			return ('id', row['id'])
		if 'user' in row:
			return ('user', row['user'])
		return ('password', row.get('passwd'))

	def clear_cache(self, port):
		# A removed/reconfigured port may still have a failed final write.
		if port in self.force_update_transfer:
			return
		if port in self.last_get_transfer: del self.last_get_transfer[port]
		if port in self.last_update_transfer: del self.last_update_transfer[port]

	def new_server(self, port, passwd, cfg):
		protocol = cfg.get('protocol', ServerPool.get_instance().config.get('protocol', 'origin'))
		method = cfg.get('method', ServerPool.get_instance().config.get('method', 'None'))
		obfs = cfg.get('obfs', ServerPool.get_instance().config.get('obfs', 'plain'))
		logging.info('db start server at port [%s] pass [%s] protocol [%s] method [%s] obfs [%s]' % (port, passwd, protocol, method, obfs))
		started = ServerPool.get_instance().new_server(port, cfg)
		if not started:
			logging.error('could not start complete listeners for port %s; will retry', port)
		return started

	def cmp(self, val1, val2):
		if type(val1) is bytes:
			val1 = common.to_str(val1)
		if type(val2) is bytes:
			val2 = common.to_str(val2)
		return val1 == val2

	@staticmethod
	def del_servers():
		pool = ServerPool.get_instance()
		ports = set()
		for name in ('tcp_servers_pool', 'tcp_ipv6_servers_pool', 'udp_servers_pool', 'udp_ipv6_servers_pool'):
			ports.update(getattr(pool, name, {}).keys())
		for port in ports:
			pool.cb_del_server(port, next_tick=False)
		if hasattr(pool, 'close_retiring_servers'):
			pool.close_retiring_servers()

	@staticmethod
	def thread_db(obj):
		import socket
		global db_instance
		pool = None
		instance = None
		try:
			socket.setdefaulttimeout(60)
			last_rows = []
			last_config = _snapshot_config(get_config())
			interval = float(last_config.UPDATE_TIME)
			instance = obj()
			db_instance = instance
			instance.configure_billing_journal()
			pool = ServerPool.get_instance()
			shell.log_shadowsocks_version()
			try:
				import resource
				logging.info('current process RLIMIT_NOFILE resource: soft %d hard %d' % resource.getrlimit(resource.RLIMIT_NOFILE))
			except (ImportError, ValueError, OSError):
				pass

			while not _stop_requested.is_set():
				previous_db_config = copy.deepcopy(getattr(instance, 'cfg', None))
				try:
					load_config()
					candidate = _snapshot_config(get_config())
					new_interval = float(candidate.UPDATE_TIME)
					if not (0 <= new_interval < float('inf')):
						raise ValueError('UPDATE_TIME must be a finite non-negative number')
					instance.load_cfg()
					instance.check_billing_configuration()
					last_config, interval = candidate, new_interval
				except (Exception, SystemExit):
					# Reload may mutate a module in place before failing. Restore a
					# detached snapshot rather than retaining the same module object.
					configloader.g_config = last_config
					if previous_db_config is not None:
						instance.cfg = previous_db_config
					logging.exception('configuration reload failed; keeping the last valid configuration')

				try:
					instance.push_db_all_user()
				except (Exception, SystemExit):
					logging.exception('traffic synchronization failed; retaining pending billing')
				try:
					rows = instance.pull_db_all_user()
					if rows is None:
						raise ValueError('user reload returned no valid snapshot')
					instance.pull_ok = True
					if rows:
						config = shell.get_config(False)
						for port in config['additional_ports']:
							val = config['additional_ports'][port].copy()
							val['port'] = int(port)
							val['enable'] = 1
							val['transfer_enable'] = 1024 ** 7
							val['u'] = 0
							val['d'] = 0
							if "password" in val:
								val["passwd"] = val["password"]
							rows.append(val)
					instance.del_server_out_of_bound_safe(last_rows, rows)
					last_rows = rows
				except (Exception, SystemExit):
					logging.exception('user synchronization failed; keeping existing listeners')
				if not pool.thread.is_alive():
					raise RuntimeError('relay event loop stopped unexpectedly: %s' % getattr(pool.thread, 'error', None))
				if instance.event.wait(interval):
					break
		except KeyboardInterrupt:
			pass
		finally:
			cleanup_error = None
			# Quiesce forwarding first so the final traffic snapshot is stable.
			if pool is not None:
				try:
					pool.stop()
				except Exception as e:
					logging.exception('relay event loop shutdown failed')
					cleanup_error = e
			if instance is not None:
				try:
					if pool is not None:
						instance.del_servers()
				except Exception as e:
					logging.exception('listener cleanup failed')
					cleanup_error = e
				try:
					if pool is not None:
						instance.flush_all_user()
				except Exception as e:
					logging.exception('final traffic flush failed')
					cleanup_error = e
				try:
					instance.close_billing_journal()
				except Exception as e:
					logging.exception('billing journal cleanup failed')
					cleanup_error = e
			if instance is None or not getattr(instance, 'force_update_transfer', None):
				db_instance = None
			_stop_requested.clear()
			if cleanup_error is not None:
				raise cleanup_error

	@staticmethod
	def thread_db_stop():
		_stop_requested.set()
		if db_instance is not None:
			db_instance.event.set()

class DbTransfer(TransferBase):
	def __init__(self):
		super(DbTransfer, self).__init__()
		self.user_pass = {} #记录更新此用户流量时被跳过多少次
		self.cfg = {
			"host": "127.0.0.1",
			"port": 3306,
			"user": "ss",
			"password": "pass",
			"db": "shadowsocks",
			"node_id": 0,
			"transfer_mul": 1.0,
			"ssl_enable": 0,
			"ssl_ca": "",
			"ssl_cert": "",
			"ssl_key": ""}
		self.load_cfg()
		self._billing_backend = 'mysql'

	def load_cfg(self):
		import json
		config_path = get_config().MYSQL_CONFIG
		with open(config_path, 'rb') as f:
			cfg = json.loads(f.read().decode('utf8'))
		if not isinstance(cfg, dict):
			raise ValueError('MySQL configuration must contain a JSON object')
		candidate = self.cfg.copy()
		candidate.update(cfg)
		self.cfg = candidate

	def _billing_connection(self):
		import cymysql
		options = dict(host=self.cfg['host'], port=self.cfg['port'],
			user=self.cfg['user'], passwd=self.cfg['password'],
			db=self.cfg['db'], charset='utf8')
		if self.cfg['ssl_enable'] == 1:
			options['ssl'] = {'ca': self.cfg['ssl_ca'], 'cert': self.cfg['ssl_cert'],
				'key': self.cfg['ssl_key']}
		return cymysql.connect(**options)

	def _validate_billing_backend(self):
		conn = self._billing_connection()
		try:
			self._validate_billing_schema(conn)
		finally:
			self._close_db_object(conn)

	def _validate_billing_schema(self, conn):
		cur = conn.cursor()
		try:
			cur.execute("SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES "
				"WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('user','ssr_billing_receipt')")
			engines = dict(cur.fetchall())
			if any(str(engines.get(table, '')).lower() != 'innodb'
				for table in ('user', 'ssr_billing_receipt')):
				raise ValueError('durable billing requires user and ssr_billing_receipt '
					'to use InnoDB; apply sql/billing-journal.sql during maintenance')
			cur.execute('SELECT @@GLOBAL.innodb_flush_log_at_trx_commit, '
				'@@GLOBAL.log_bin, @@GLOBAL.sync_binlog')
			flush, binary_logging, sync_binary_log = cur.fetchone()
			if int(flush) != 1 or (int(binary_logging) and int(sync_binary_log) != 1):
				raise ValueError('durable billing requires innodb_flush_log_at_trx_commit=1 '
					'and sync_binlog=1 when binary logging is enabled')
			cur.execute("SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME "
				"FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() "
				"AND TABLE_NAME IN ('user','ssr_billing_receipt') ORDER BY SEQ_IN_INDEX")
			unique = {}
			for table, name, non_unique, sequence, column in cur.fetchall():
				if not non_unique:
					unique.setdefault((table, name), []).append(column)
			if unique.get(('ssr_billing_receipt', 'PRIMARY')) != ['journal_id', 'sequence']:
				raise ValueError('durable billing requires the composite primary key from sql/billing-journal.sql')
			if not any(table == 'user' and columns == ['ssr_billing_id']
				for (table, name), columns in unique.items()):
				raise ValueError('durable billing requires unique immutable account identity tokens')
			cur.execute("SELECT TRIGGER_NAME, EVENT_MANIPULATION, ACTION_TIMING, ACTION_STATEMENT "
				"FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() "
				"AND EVENT_OBJECT_TABLE='user'")
			triggers = dict((name, (event, timing, statement))
				for name, event, timing, statement in cur.fetchall())
			required = {
				'ssr_billing_user_insert': ('INSERT', "new.ssr_billing_id=replace(uuid(),'-','')"),
				'ssr_billing_user_update': ('UPDATE', 'new.ssr_billing_id=old.ssr_billing_id')}
			for name, (event, statement) in required.items():
				actual = triggers.get(name)
				body = ''.join(actual[2].lower().replace('`', '').split()) if actual else ''
				if actual is None or actual[:2] != (event, 'BEFORE') or statement not in body:
					raise ValueError('durable billing requires visible account identity triggers from sql/billing-journal.sql')
			cur.execute('SELECT ssr_billing_id FROM user WHERE 1=0')
			cur.execute('SELECT journal_id,sequence,payload_hash FROM ssr_billing_receipt WHERE 1=0')
		finally:
			self._close_db_object(cur)

	def _apply_billing_batch(self, batch):
		"""Receipt and matching account increments commit in one transaction."""
		conn = self._billing_connection()
		cur = None
		applied = []
		try:
			conn.autocommit(False)
			self._validate_billing_schema(conn)
			cur = conn.cursor()
			digest = billing_journal.payload_hash(batch)
			cur.execute('SELECT payload_hash FROM ssr_billing_receipt '
				'WHERE journal_id=%s AND sequence=%s FOR UPDATE',
				(batch['journal_id'], batch['sequence']))
			receipt = cur.fetchone()
			if receipt is not None:
				if receipt[0] != digest:
					raise ValueError('billing receipt conflicts with the immutable journal batch')
				conn.commit()
				return
			identities = sorted(set(entry['identity'] for entry in batch['entries']))
			placeholders = ','.join(['%s'] * len(identities))
			cur.execute('SELECT port,ssr_billing_id FROM user WHERE ssr_billing_id IN (' +
				placeholders + ') FOR UPDATE', tuple(identities))
			accounts = set()
			for port, identity in cur.fetchall():
				if identity in accounts:
					raise ValueError('duplicate account identities cannot be billed safely')
				accounts.add(identity)
			totals = {}
			for entry in batch['entries']:
				if entry['identity'] in accounts:
					applied.append(entry)
					total = totals.setdefault(entry['identity'], [0, 0])
					total[0] += entry['bill_u']
					total[1] += entry['bill_d']
			# The receipt is inserted even when all original accounts were deleted.
			# A recreated port can therefore never receive this obsolete batch.
			cur.execute('INSERT INTO ssr_billing_receipt '
				'(journal_id,sequence,payload_hash) VALUES (%s,%s,%s)',
				(batch['journal_id'], batch['sequence'], digest))
			if applied:
				ordered = sorted(totals)
				up = ' '.join(['WHEN %s THEN u+%s'] * len(ordered))
				down = ' '.join(['WHEN %s THEN d+%s'] * len(ordered))
				params = []
				for identity in ordered:
					params.extend((identity, totals[identity][0]))
				for identity in ordered:
					params.extend((identity, totals[identity][1]))
				params.append(batch['created_at'])
				params.extend(ordered)
				cur.execute('UPDATE user SET u=CASE ssr_billing_id ' + up + ' ELSE u END, '
					'd=CASE ssr_billing_id ' + down + ' ELSE d END, t=%s WHERE ssr_billing_id IN (' +
					','.join(['%s'] * len(ordered)) + ')', tuple(params))
			conn.commit()
			# Telemetry is outside the receipt transaction. It may be absent after
			# a crash, but must never decide whether committed traffic is retried.
			if hasattr(self, '_billing_telemetry'):
				try:
					self._billing_telemetry(conn, batch, applied)
				except Exception as error:
					logging.warning('node statistics update failed: %s', error)
		except BaseException:
			try:
				conn.rollback()
			except Exception as error:
				logging.error('traffic rollback failed: %s', error)
			raise
		finally:
			self._close_db_object(cur)
			self._close_db_object(conn)

	@staticmethod
	def _close_db_object(obj):
		if obj is not None:
			try:
				obj.close()
			except Exception as error:
				logging.warning('database cleanup failed: %s', error)

	def update_all_user(self, dt_transfer):
		import cymysql
		update_transfer = {}
		
		query_head = 'UPDATE user'
		query_sub_when = ''
		query_sub_when2 = ''
		query_sub_in = None
		last_time = time.time()

		for id in dt_transfer.keys():
			transfer = dt_transfer[id]
			#小于最低更新流量的先不更新
			update_trs = 1024 * (2048 - self.user_pass.get(id, 0) * 64)
			if transfer[0] + transfer[1] < update_trs and id not in self.force_update_transfer:
				self.user_pass[id] = self.user_pass.get(id, 0) + 1
				continue
			if id in self.user_pass:
				del self.user_pass[id]

			query_sub_when += ' WHEN %s THEN u+%s' % (id, int(transfer[0] * self.cfg["transfer_mul"]))
			query_sub_when2 += ' WHEN %s THEN d+%s' % (id, int(transfer[1] * self.cfg["transfer_mul"]))
			update_transfer[id] = transfer

			if query_sub_in is not None:
				query_sub_in += ',%s' % id
			else:
				query_sub_in = '%s' % id

		if query_sub_when == '':
			return update_transfer
		query_sql = query_head + ' SET u = CASE port' + query_sub_when + \
					' END, d = CASE port' + query_sub_when2 + \
					' END, t = ' + str(int(last_time)) + \
					' WHERE port IN (%s)' % query_sub_in
		if self.cfg["ssl_enable"] == 1:
			conn = cymysql.connect(host=self.cfg["host"], port=self.cfg["port"],
					user=self.cfg["user"], passwd=self.cfg["password"],
					db=self.cfg["db"], charset='utf8',
					ssl={'ca':self.cfg["ssl_ca"],'cert':self.cfg["ssl_cert"],'key':self.cfg["ssl_key"]})
		else:
			conn = cymysql.connect(host=self.cfg["host"], port=self.cfg["port"],
					user=self.cfg["user"], passwd=self.cfg["password"],
					db=self.cfg["db"], charset='utf8')

		try:
			cur = conn.cursor()
			try:
				cur.execute(query_sql)
			except Exception as e:
				logging.error(e)
				update_transfer = {}

			cur.close()
			conn.commit()
		except Exception as e:
			logging.error(e)
			update_transfer = {}
		finally:
			conn.close()

		return update_transfer

	def pull_db_all_user(self):
		import cymysql
		#数据库所有用户信息
		if self.cfg["ssl_enable"] == 1:
			conn = cymysql.connect(host=self.cfg["host"], port=self.cfg["port"],
					user=self.cfg["user"], passwd=self.cfg["password"],
					db=self.cfg["db"], charset='utf8',
					ssl={'ca':self.cfg["ssl_ca"],'cert':self.cfg["ssl_cert"],'key':self.cfg["ssl_key"]})
		else:
			conn = cymysql.connect(host=self.cfg["host"], port=self.cfg["port"],
					user=self.cfg["user"], passwd=self.cfg["password"],
					db=self.cfg["db"], charset='utf8')

		try:
			rows = self.pull_db_users(conn)
		finally:
			conn.close()

		if not rows:
			logging.warning('no user in db')
		self._accept_billing_rows(rows)
		return rows

	def pull_db_users(self, conn):
		try:
			switchrule = importloader.load('switchrule')
			keys = switchrule.getKeys(self.key_list)
		except Exception as e:
			keys = self.key_list
		keys = list(keys)
		if self._billing_journal is not None and billing_journal.IDENTITY_KEY not in keys:
			keys.append(billing_journal.IDENTITY_KEY)

		cur = conn.cursor()
		cur.execute("SELECT " + ','.join(keys) + " FROM user")
		rows = []
		for r in cur.fetchall():
			d = {}
			for column in range(len(keys)):
				d[keys[column]] = r[column]
			rows.append(d)
		cur.close()
		return rows

class Dbv3Transfer(DbTransfer):
	def __init__(self):
		super(Dbv3Transfer, self).__init__()
		self.update_node_state = True if get_config().API_INTERFACE != 'legendsockssr' else False
		if self.update_node_state:
			self.key_list += ['id']
		self.key_list += ['method']
		if self.update_node_state:
			self.ss_node_info_name = 'ss_node_info_log'
			if get_config().API_INTERFACE == 'sspanelv3ssr':
				self.key_list += ['obfs', 'protocol']
			if get_config().API_INTERFACE == 'glzjinmod':
				self.key_list += ['obfs', 'protocol']
				self.ss_node_info_name = 'ss_node_info'
		else:
			self.key_list += ['obfs', 'protocol']
		self.start_time = time.time()

	def _billing_telemetry(self, conn, batch, entries):
		if not self.update_node_state:
			return
		conn.autocommit(True)
		for entry in entries:
			if entry['uid'] is not None:
				self._write_node_stat(conn,
					"INSERT INTO `user_traffic_log` (`id`, `user_id`, `u`, `d`, `node_id`, `rate`, `traffic`, `log_time`) VALUES (NULL, '%s', '%s', '%s', '%s', '%s', '%s', unix_timestamp()); " %
					(entry['uid'], entry['u'], entry['d'], batch['node_id'], batch['rate'],
					self.traffic_format((entry['u'] + entry['d']) * batch['rate'])))
		self._write_node_stat(conn,
			"INSERT INTO `ss_node_online_log` (`id`, `node_id`, `online_user`, `log_time`) VALUES (NULL, '%s', '%s', unix_timestamp()); " %
			(self.cfg['node_id'], len(self.onlineuser_cache)))
		self._write_node_stat(conn,
			"INSERT INTO `%s` (`id`, `node_id`, `uptime`, `load`, `log_time`) VALUES (NULL, '%s', '%s', '%s', '%s', unix_timestamp()); " %
			(self.ss_node_info_name, self.cfg['node_id'], self.uptime(), self.load()))

	def _billing_idle_telemetry(self):
		if not self.update_node_state:
			return
		conn = self._billing_connection()
		try:
			self._billing_telemetry(conn, None, [])
		finally:
			self._close_db_object(conn)

	def update_all_user(self, dt_transfer):
		import cymysql
		selected = {}
		query_sub_when = ''
		query_sub_when2 = ''
		ports = []
		for id in dt_transfer:
			transfer = dt_transfer[id]
			update_trs = 1024 * (2048 - self.user_pass.get(id, 0) * 64)
			if sum(transfer) < update_trs and id not in self.force_update_transfer:
				self.user_pass[id] = self.user_pass.get(id, 0) + 1
				continue
			query_sub_when += ' WHEN %s THEN u+%s' % (id, int(transfer[0] * self.cfg["transfer_mul"]))
			query_sub_when2 += ' WHEN %s THEN d+%s' % (id, int(transfer[1] * self.cfg["transfer_mul"]))
			selected[id] = list(transfer)
			ports.append(str(id))

		if not selected and not self.update_node_state:
			return {}
		options = dict(host=self.cfg["host"], port=self.cfg["port"],
			user=self.cfg["user"], passwd=self.cfg["password"],
			db=self.cfg["db"], charset='utf8')
		if self.cfg["ssl_enable"] == 1:
			options['ssl'] = {'ca': self.cfg["ssl_ca"], 'cert': self.cfg["ssl_cert"], 'key': self.cfg["ssl_key"]}
		conn = cymysql.connect(**options)
		update_transfer = {}
		try:
			if selected:
				cur = None
				try:
					conn.autocommit(False)
					cur = conn.cursor()
					query = ('UPDATE user SET u = CASE port' + query_sub_when +
						' END, d = CASE port' + query_sub_when2 +
						' END, t = ' + str(int(time.time())) +
						' WHERE port IN (%s)' % ','.join(ports))
					cur.execute(query)
					conn.commit()
					# The billing baseline must only acknowledge committed traffic.
					update_transfer = selected
					for id in selected:
						self.user_pass.pop(id, None)
				except Exception as e:
					logging.error('traffic update failed: %s', e)
					try:
						conn.rollback()
					except Exception as rollback_error:
						logging.error('traffic rollback failed: %s', rollback_error)
				finally:
					self._close_db_object(cur)

			# Optional panel telemetry is best effort. A telemetry failure after
			# commit must never cause already billed traffic to be sent again.
			if self.update_node_state and (not selected or update_transfer):
				try:
					conn.autocommit(True)
					for id in update_transfer:
						if id in self.port_uid_table:
							transfer = update_transfer[id]
							self._write_node_stat(conn,
								"INSERT INTO `user_traffic_log` (`id`, `user_id`, `u`, `d`, `node_id`, `rate`, `traffic`, `log_time`) VALUES (NULL, '%s', '%s', '%s', '%s', '%s', '%s', unix_timestamp()); " %
								(self.port_uid_table[id], transfer[0], transfer[1], self.cfg["node_id"], self.cfg["transfer_mul"], self.traffic_format(sum(transfer) * self.cfg["transfer_mul"])))
					self._write_node_stat(conn,
						"INSERT INTO `ss_node_online_log` (`id`, `node_id`, `online_user`, `log_time`) VALUES (NULL, '%s', '%s', unix_timestamp()); " %
						(self.cfg["node_id"], len(self.onlineuser_cache)))
					self._write_node_stat(conn,
						"INSERT INTO `%s` (`id`, `node_id`, `uptime`, `load`, `log_time`) VALUES (NULL, '%s', '%s', '%s', unix_timestamp()); " %
						(self.ss_node_info_name, self.cfg["node_id"], self.uptime(), self.load()))
				except Exception as e:
					logging.warning('node statistics update failed: %s', e)
		finally:
			self._close_db_object(conn)
		return update_transfer

	@staticmethod
	def _close_db_object(obj):
		if obj is not None:
			try:
				obj.close()
			except Exception as e:
				logging.warning('database cleanup failed: %s', e)

	def _write_node_stat(self, conn, query):
		cur = None
		try:
			cur = conn.cursor()
			cur.execute(query)
		except Exception as e:
			logging.warning('node statistics update failed: %s', e)
		finally:
			self._close_db_object(cur)

	def pull_db_users(self, conn):
		try:
			switchrule = importloader.load('switchrule')
			keys = switchrule.getKeys(self.key_list)
		except Exception:
			keys = self.key_list
		keys = list(keys)
		if self._billing_journal is not None and billing_journal.IDENTITY_KEY not in keys:
			keys.append(billing_journal.IDENTITY_KEY)

		rate = None
		if self.update_node_state:
			cur = conn.cursor()
			try:
				cur.execute("SELECT traffic_rate FROM ss_node where `id`='" + str(self.cfg["node_id"]) + "'")
				nodeinfo = cur.fetchone()
				if nodeinfo is None:
					raise ValueError('configured node was not found in ss_node')
				rate = float(nodeinfo[0])
			finally:
				self._close_db_object(cur)

		cur = conn.cursor()
		try:
			cur.execute("SELECT " + ','.join(keys) + " FROM user")
			rows = []
			for record in cur.fetchall():
				row = {}
				for column in range(len(keys)):
					row[keys[column]] = record[column]
				rows.append(row)
		finally:
			self._close_db_object(cur)
		# Only a completely fetched snapshot is allowed to change active state.
		# An actual empty result remains [], while query/fetch failures propagate.
		if rate is not None:
			self.cfg['transfer_mul'] = rate
		return rows

	def load(self):
		import os
		return os.popen("cat /proc/loadavg | awk '{ print $1\" \"$2\" \"$3 }'").readlines()[0]

	def uptime(self):
		return time.time() - self.start_time

	def traffic_format(self, traffic):
		if traffic < 1024 * 8:
			return str(int(traffic)) + "B";

		if traffic < 1024 * 1024 * 2:
			return str(round((traffic / 1024.0), 2)) + "KB";

		return str(round((traffic / 1048576.0), 2)) + "MB";

class MuJsonTransfer(TransferBase):
	def __init__(self):
		super(MuJsonTransfer, self).__init__()
		self._billing_backend = 'json'

	def _apply_billing_batch(self, batch):
		digest = billing_journal.payload_hash(batch)
		entries = {}
		for entry in batch['entries']:
			total = entries.setdefault(entry['identity'], [0, 0])
			total[0] += entry['bill_u']
			total[1] += entry['bill_d']
		with json_store.transaction(get_config().MUDB_FILE, sync_if_unchanged=True) as rows:
			seen = set()
			seen_identities = set()
			for row in rows:
				port = row.get('port')
				if port in seen:
					raise ValueError('duplicate account ports cannot be billed safely')
				seen.add(port)
				identity = row.get(billing_journal.IDENTITY_KEY)
				if identity is not None:
					if identity in seen_identities:
						raise ValueError('duplicate account identities cannot be billed safely')
					seen_identities.add(identity)
				entry = entries.get(identity)
				if entry is None:
					continue
				receipts = row.setdefault(billing_journal.JSON_RECEIPTS_KEY, {})
				receipt = receipts.get(batch['journal_id'])
				if receipt is not None:
					if receipt['sequence'] == batch['sequence'] and receipt['hash'] != digest:
						raise ValueError('billing receipt conflicts with the immutable journal batch')
					if receipt['sequence'] >= batch['sequence']:
						continue
				row['u'] += entry[0]
				row['d'] += entry[1]
				# One high-water receipt per journal/account is sufficient because
				# the outbox applies batches strictly in sequence under one owner.
				receipts[batch['journal_id']] = {'sequence': batch['sequence'], 'hash': digest}

	def update_all_user(self, dt_transfer):
		if not dt_transfer:
			return {}
		updated = {}
		config_path = get_config().MUDB_FILE
		with json_store.transaction(config_path) as rows:
			for row in rows:
				if "port" in row:
					port = row["port"]
					if port in dt_transfer:
						row["u"] += dt_transfer[port][0]
						row["d"] += dt_transfer[port][1]
						updated[port] = list(dt_transfer[port])
		return updated

	def pull_db_all_user(self):
		config_path = get_config().MUDB_FILE
		if self._billing_journal is None:
			rows = json_store.read_json(config_path)
		else:
			import uuid
			with json_store.transaction(config_path, sync_if_unchanged=True) as stored:
				identities = set()
				for row in stored:
					if billing_journal.IDENTITY_KEY not in row:
						row[billing_journal.IDENTITY_KEY] = uuid.uuid4().hex
					identity = row[billing_journal.IDENTITY_KEY]
					if not billing_journal.valid_identity(identity) or identity in identities:
						raise ValueError('invalid or duplicate JSON billing account identity')
					if not isinstance(row.get(billing_journal.JSON_RECEIPTS_KEY, {}), dict):
						raise ValueError('invalid JSON billing receipts')
					identities.add(identity)
				rows = copy.deepcopy(stored)
			self._accept_billing_rows(rows)
		for row in rows:
			try:
				if 'forbidden_ip' in row:
					row['forbidden_ip'] = common.IPNetwork(row['forbidden_ip'])
			except Exception as e:
				logging.error(e)
			try:
				if 'forbidden_port' in row:
					row['forbidden_port'] = common.PortRange(row['forbidden_port'])
			except Exception as e:
				logging.error(e)

		if not rows:
			logging.warning('no user in json file')
		return rows

