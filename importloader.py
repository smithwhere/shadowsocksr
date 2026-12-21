#!/usr/bin/python
# -*- coding: UTF-8 -*-

try:
	from importlib import reload
except ImportError:  # Python 2 and 3.3
	from imp import reload


def load(name, strict=False):
	try:
		return reload(__import__(name))
	except Exception:
		if strict:
			raise
		# Let loads() try the next configuration module.
		return None


def loads(namelist):
	for name in namelist:
		obj = load(name)
		if obj is not None:
			return obj
