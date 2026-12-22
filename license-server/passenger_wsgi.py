# -*- coding: utf-8 -*-
"""cPanel Setup Python App / Passenger entry point.

Passenger may load this startup file under the module name ``app``.
A plain ``from app import application`` then imports this very file
again and recurses. Load the real ``app.py`` by file path under a
unique name instead, and register it as ``app`` so sibling modules
(e.g. dns_sales, which does ``import app as master``) share the
same module instance.
"""
import importlib.util
import os
import sys

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if _BASE_DIR not in sys.path:
    sys.path.insert(0, _BASE_DIR)

_spec = importlib.util.spec_from_file_location(
    "rmd_panel_app", os.path.join(_BASE_DIR, "app.py"))
_module = importlib.util.module_from_spec(_spec)
sys.modules["rmd_panel_app"] = _module
sys.modules["app"] = _module
_spec.loader.exec_module(_module)

application = _module.application
