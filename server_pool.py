#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright (c) 2014 clowwindy
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import os
import logging
import struct
import time
from shadowsocks import shell, eventloop, tcprelay, udprelay, asyncdns, common, obfs
import threading
import sys
import traceback
import errno
from socket import *
from configloader import load_config, get_config

class MainThread(threading.Thread):
	def __init__(self, params):
		super(MainThread, self).__init__()
		self.params = params
		self.error = None

	def run(self):
		try:
			ServerPool._loop(*self.params)
		except BaseException as e:
			self.error = e
			logging.exception('relay event loop worker terminated')

class ServerPool(object):

	instance = None

	def __init__(self):
		shell.check_python()
		self.config = shell.get_config(False)
		self.dns_resolver = asyncdns.DNSResolver()
		if not self.config.get('dns_ipv6', False):
			asyncdns.IPV6_CONNECTION_SUPPORT = False

		self.mgr = None #asyncmgr.ServerMgr()

		self.tcp_servers_pool = {}
		self.tcp_ipv6_servers_pool = {}
		self.udp_servers_pool = {}
		self.udp_ipv6_servers_pool = {}
		self.stat_counter = {}
		self._retired_transfer = {}
		self._retiring_relays = []
		self._retiring_user_limits = {}
		self._retiring_user_sources = {}
		self._retiring_source_users = {}
		self._retiring_shared_sources = set()
		self._force_transfer_users = set()
		self._ipv6_fallback_ports = set()

		self.loop = eventloop.EventLoop()
		self.thread = MainThread( (self.loop, self.dns_resolver, self.mgr) )
		self.thread.start()

	@staticmethod
	def get_instance():
		if ServerPool.instance is None:
			ServerPool.instance = ServerPool()
		return ServerPool.instance

	def stop(self):
		self.loop.stop()
		if self.thread is not threading.current_thread():
			self.thread.join(eventloop.TIMEOUT_PRECISION + 1)
			if self.thread.is_alive():
				raise RuntimeError('relay event loop did not stop')

	@staticmethod
	def _loop(loop, dns_resolver, mgr):
		try:
			if mgr is not None:
				mgr.add_to_loop(loop)
			dns_resolver.add_to_loop(loop)
			loop.run()
		finally:
			dns_resolver.close()

	def server_is_run(self, port):
		port = int(port)
		ret = 0
		if port in self.tcp_servers_pool:
			ret = 1
		if port in self.tcp_ipv6_servers_pool:
			ret |= 2
		return ret

	@staticmethod
	def _dual_stack_pair(tcp, udp):
		if 'IPV6_V6ONLY' not in globals():
			return False
		for relay in (tcp, udp):
			try:
				if relay._server_socket.getsockopt(IPPROTO_IPV6, IPV6_V6ONLY) != 0:
					return False
			except (AttributeError, IOError, OSError):
				return False
		return True

	def server_run_status(self, port):
		port = int(port)
		ipv6_pair = port in self.tcp_ipv6_servers_pool and port in self.udp_ipv6_servers_pool
		if 'server_ipv6' in self.config and not ipv6_pair:
			if port not in getattr(self, '_ipv6_fallback_ports', set()):
				return False
		if 'server' in self.config:
			ipv4_pair = port in self.tcp_servers_pool and port in self.udp_servers_pool
			if not ipv4_pair:
				if not (ipv6_pair and common.to_str(self.config['server']) in ('', '0.0.0.0') and
					common.to_str(self.config.get('server_ipv6', '')).strip('[]') == '::' and
					self._dual_stack_pair(self.tcp_ipv6_servers_pool[port], self.udp_ipv6_servers_pool[port])):
					return False
		return 'server' in self.config or 'server_ipv6' in self.config

	def _ipv4_fallback_allowed(self, address, error):
		if address != '::' or 'server' not in self.config:
			return False
		if eventloop.errno_from_exception(error) not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL):
			return False
		try:
			inet_aton(common.to_str(self.config['server']) or '0.0.0.0')
		except (TypeError, ValueError, IOError, OSError):
			return False
		return True

	@staticmethod
	def _close_relay(relay, next_tick=False):
		try:
			relay.close(next_tick=next_tick)
		except Exception:
			logging.exception('listener cleanup failed')
			# A partially registered relay may not be able to unregister itself.
			# Its listening socket must still be released for a later retry.
			sock = getattr(relay, '_server_socket', None)
			if sock is not None and not next_tick:
				try:
					sock.close()
				except Exception:
					logging.exception('listener socket cleanup failed')

	def new_server(self, port, user_config):
		try:
			port = int(port)
			if not 0 < port < 65536:
				raise ValueError('port must be in the range 1..65535')
		except (TypeError, ValueError):
			logging.error('invalid server port: %r', port)
			return False
		if self.server_run_status(port):
			logging.info('server already running at port %d', port)
			return True
		if any(port in pool for pool in (self.tcp_servers_pool, self.udp_servers_pool,
			self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool)):
			self.cb_del_server(port, next_tick=False)

		created = []
		staged = []
		covers_ipv4 = False
		ipv6_fallback = False
		try:
			for key, tcp_pool, udp_pool in (
				('server_ipv6', self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool),
				('server', self.tcp_servers_pool, self.udp_servers_pool)):
				if key not in self.config:
					continue
				if key == 'server' and covers_ipv4 and common.to_str(self.config[key]) in ('', '0.0.0.0'):
					logging.info('IPv6 wildcard listeners also cover IPv4 port %d', port)
					continue
				a_config = self.config.copy()
				a_config.update(user_config)
				address = common.to_str(a_config[key])
				if address.startswith('[') and address.endswith(']'):
					address = address[1:-1]
				a_config['server'] = address
				a_config['server_port'] = port
				a_config['max_connect'] = 128
				a_config['method'] = common.to_str(a_config['method'])
				logging.info('starting server at %s:%d', address, port)
				family_start = len(created)
				try:
					kwargs = {'stat_counter': self.stat_counter} if key == 'server_ipv6' else {}
					tcp_server = tcprelay.TCPRelay(a_config, self.dns_resolver, False, **kwargs)
					created.append(tcp_server)
					udp_server = udprelay.UDPRelay(a_config, self.dns_resolver, False, **kwargs)
					created.append(udp_server)
				except (IOError, OSError) as e:
					if key != 'server_ipv6' or not self._ipv4_fallback_allowed(address, e):
						raise
					for relay in reversed(created[family_start:]):
						self._close_relay(relay)
					del created[family_start:]
					ipv6_fallback = True
					logging.warning('IPv6 wildcard unavailable on port %d; using configured IPv4 address: %s', port, e)
					continue
				staged.append((tcp_pool, udp_pool, tcp_server, udp_server))
				if key == 'server_ipv6' and address == '::':
					covers_ipv4 = self._dual_stack_pair(tcp_server, udp_server)
			if not staged:
				raise ValueError('no server listen address configured')
			for relay in created:
				relay.add_to_loop(self.loop)
		except Exception:
			logging.exception('failed to start complete TCP/UDP listeners on port %d', port)
			for relay in reversed(created):
				self._close_relay(relay)
			return False
		for tcp_pool, udp_pool, tcp_server, udp_server in staged:
			tcp_pool[port] = tcp_server
			udp_pool[port] = udp_server
		if not hasattr(self, '_ipv6_fallback_ports'):
			self._ipv6_fallback_ports = set()
		if ipv6_fallback:
			self._ipv6_fallback_ports.add(port)
		return True

	def del_server(self, port):
		port = int(port)
		logging.info("del server at %d" % port)
		try:
			udpsock = socket(AF_INET, SOCK_DGRAM)
			udpsock.sendto('%s:%s:0:0' % (get_config().MANAGE_PASS, port), (get_config().MANAGE_BIND_IP, get_config().MANAGE_PORT))
			udpsock.close()
		except Exception as e:
			logging.warn(e)
		return True

	def cb_del_server(self, port, next_tick=True):
		port = int(port)
		self._ensure_transfer_state()
		getattr(self, '_ipv6_fallback_ports', set()).discard(port)
		for pool in (self.tcp_servers_pool, self.udp_servers_pool,
			self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool):
			relay = pool.pop(port, None)
			if relay is not None:
				# Deferred close can still complete writes in existing handlers.
				# Keep the source visible to accounting until it is quiescent.
				self._retiring_relays.append((port, relay))
				values = self._relay_transfer(port, relay)
				self._index_retiring_source(port, relay, values)
				self._force_transfer_users.update(values)
				self._close_relay(relay, next_tick=next_tick)
		logging.info('stopped server at port %d', port)
		return True

	def update_mu_users(self, port, users):
		port = int(port)
		if port in self.tcp_servers_pool:
			try:
				self.tcp_servers_pool[port].update_users(users)
			except Exception as e:
				logging.warn(e)
			try:
				self.udp_servers_pool[port].update_users(users)
			except Exception as e:
				logging.warn(e)
		if port in self.tcp_ipv6_servers_pool:
			try:
				self.tcp_ipv6_servers_pool[port].update_users(users)
			except Exception as e:
				logging.warn(e)
			try:
				self.udp_ipv6_servers_pool[port].update_users(users)
			except Exception as e:
				logging.warn(e)

	def get_server_transfer(self, port):
		port = int(port)
		uid = struct.pack('<I', port)
		ret = [0, 0]
		if port in self.tcp_servers_pool:
			ret[0], ret[1] = self.tcp_servers_pool[port].get_ud()
		if port in self.udp_servers_pool:
			u, d = self.udp_servers_pool[port].get_ud()
			ret[0] += u
			ret[1] += d
		if port in self.tcp_ipv6_servers_pool:
			u, d = self.tcp_ipv6_servers_pool[port].get_ud()
			ret[0] += u
			ret[1] += d
		if port in self.udp_ipv6_servers_pool:
			u, d = self.udp_ipv6_servers_pool[port].get_ud()
			ret[0] += u
			ret[1] += d
		return ret

	def get_server_mu_transfer(self, server):
		return server.get_users_ud()

	def update_mu_transfer(self, user_dict, u, d):
		for uid in u:
			port = struct.unpack('<I', uid)[0]
			if port not in user_dict:
				user_dict[port] = [0, 0]
			user_dict[port][0] += u[uid]
		for uid in d:
			port = struct.unpack('<I', uid)[0]
			if port not in user_dict:
				user_dict[port] = [0, 0]
			user_dict[port][1] += d[uid]

	def _ensure_transfer_state(self):
		if not hasattr(self, '_retired_transfer'):
			self._retired_transfer = {}
			self._retiring_relays = []
			self._force_transfer_users = set()
		if not hasattr(self, '_retiring_user_limits'):
			self._retiring_user_limits = {}
		if not hasattr(self, '_retiring_user_sources'):
			self._retiring_user_sources = {}
			self._retiring_source_users = {}
			self._retiring_shared_sources = set()

	def _index_retiring_source(self, port, relay, values):
		source = (port, relay)
		if self._relay_is_shared(relay):
			self._retiring_shared_sources.add(source)
		else:
			# Include actual user counters as well as the direct listening port.
			users = self._retiring_source_users.setdefault(relay, set())
			for user in values:
				if user not in users:
					self._retiring_user_sources.setdefault(user, set()).add(source)
					users.add(user)

	def exclude_retiring_user(self, user):
		"""End the old identity on live shared and retiring sources before reuse."""
		self._ensure_transfer_state()
		uid = struct.pack('<I', user)
		for pool in (self.tcp_servers_pool, self.udp_servers_pool,
			self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool):
			for relay in list(pool.values()):
				if self._relay_is_shared(relay) and hasattr(relay, 'del_user'):
					relay.del_user(uid)
		sources = set(self._retiring_user_sources.get(user, ()))
		sources.update(self._retiring_shared_sources)
		for port, relay in sources:
			limits = self._retiring_user_limits.setdefault(relay, {})
			if user not in limits:
				# Even a user absent from this sample can first appear during close.
				limits[user] = list(self._relay_transfer(port, relay).get(user, [0, 0]))

	@staticmethod
	def _merge_transfer(target, source):
		for user, values in source.items():
			previous = target.setdefault(user, [0, 0])
			previous[0] += values[0]
			previous[1] += values[1]

	@staticmethod
	def _relay_is_shared(relay):
		config = relay._config
		return getattr(relay, 'mu', False) or (
			common.to_str(config.get('protocol', 'origin')) in obfs.mu_protocol() and
			'#' in common.to_str(config.get('protocol_param', '')))

	def _relay_transfer(self, port, relay):
		ret = {}
		# Shared listeners attribute traffic to users. Their temporary unassigned
		# counter must not also be billed to the shared listening port.
		if not self._relay_is_shared(relay):
			ret[port] = list(relay.get_ud())
		u, d = relay.get_users_ud()
		self.update_mu_transfer(ret, u, d)
		# Retain the old contribution so cumulative totals never fall, but keep
		# its later closing bytes out of a new account using the same user ID.
		for user, values in self._retiring_user_limits.get(relay, {}).items():
			ret[user] = list(values)
		return ret

	@staticmethod
	def _relay_is_quiescent(relay):
		return (getattr(relay, '_server_socket', None) is None and
			not getattr(relay, '_fd_to_handlers', {}) and
			not getattr(relay, '_sockets', set()))

	def get_server_users_transfer(self, port):
		"""Current source contributions, used to force every affected user."""
		self._ensure_transfer_state()
		ret = {}
		for pool in (self.tcp_servers_pool, self.udp_servers_pool,
			self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool):
			if port in pool:
				self._merge_transfer(ret, self._relay_transfer(port, pool[port]))
		for retired_port, relay in self._retiring_relays:
			if retired_port == port:
				self._merge_transfer(ret, self._relay_transfer(port, relay))
		return ret

	def get_force_transfer_users(self):
		self._ensure_transfer_state()
		return self._force_transfer_users.copy()

	def acknowledge_transfer_users(self, users):
		self._ensure_transfer_state()
		self._force_transfer_users.difference_update(users)

	def close_retiring_servers(self):
		"""Finish any deferred closes after the forwarding loop has stopped."""
		self._ensure_transfer_state()
		for port, relay in self._retiring_relays:
			self._close_relay(relay, next_tick=False)

	def get_servers_transfer(self):
		"""Lifetime billable totals, continuous across all listener generations.

		Each live or closing relay contributes once. Closed sources are folded
		into the retired totals only after their sockets and handlers are gone.
		All sampling/state transitions occur on the management thread.
		"""
		self._ensure_transfer_state()
		ret = dict((user, list(values)) for user, values in self._retired_transfer.items())
		retiring = []
		for port, relay in self._retiring_relays:
			quiescent = self._relay_is_quiescent(relay)
			values = self._relay_transfer(port, relay)
			self._merge_transfer(ret, values)
			self._force_transfer_users.update(values)
			if quiescent:
				self._merge_transfer(self._retired_transfer, values)
				self._retiring_user_limits.pop(relay, None)
				source = (port, relay)
				self._retiring_shared_sources.discard(source)
				for user in self._retiring_source_users.pop(relay, ()):
					sources = self._retiring_user_sources[user]
					sources.discard(source)
					if not sources:
						del self._retiring_user_sources[user]
			else:
				self._index_retiring_source(port, relay, values)
				retiring.append((port, relay))
		self._retiring_relays = retiring
		for pool in (self.tcp_servers_pool, self.udp_servers_pool,
			self.tcp_ipv6_servers_pool, self.udp_ipv6_servers_pool):
			for port, relay in list(pool.items()):
				self._merge_transfer(ret, self._relay_transfer(port, relay))
		return ret
