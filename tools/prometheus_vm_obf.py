#!/usr/bin/env python3
"""Compatibility entry module forwarding to standalone root `luaobf.py`."""

from __future__ import annotations

import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from luaobf import *  # noqa: F401,F403
from luaobf import main

if __name__ == "__main__":
    sys.exit(main())
