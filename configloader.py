#!/usr/bin/python
# -*- coding: UTF-8 -*-
import importloader
import copy
import sys

g_config = None
_selected_module = None


def _reload_config_module(name):
	module = sys.modules.get(name)
	previous = None
	if module is not None:
		previous = module.__dict__.copy()
		for key, value in list(previous.items()):
			if not key.startswith('__'):
				try:
					previous[key] = copy.deepcopy(value)
				except (TypeError, ValueError):
					pass
	try:
		return importloader.load(name, strict=True)
	except Exception:
		# reload() executes in the existing module dictionary. Restore it even
		# when a valid prefix ran before a later statement failed.
		if previous is not None:
			module.__dict__.clear()
			module.__dict__.update(previous)
		raise


def _optional_module_missing(name):
	# Distinguish absence from an ImportError raised by an existing config or
	# one of its dependencies, including on Python 2 without ImportError.name.
	if name in sys.modules:
		return False
	try:
		from importlib.util import find_spec
	except ImportError:
		import imp
		try:
			stream, path, description = imp.find_module(name)
		except ImportError:
			return True
		if stream is not None:
			stream.close()
		return False
	return find_spec(name) is None

def load_config():
	global g_config, _selected_module
	if _selected_module == 'userapiconfig':
		candidate = _reload_config_module(_selected_module)
	else:
		try:
			candidate = _reload_config_module('userapiconfig')
		except ImportError:
			if not _optional_module_missing('userapiconfig'):
				raise
			candidate = _reload_config_module('apiconfig')
	g_config = candidate
	_selected_module = candidate.__name__

def get_config():
	return g_config

load_config()

