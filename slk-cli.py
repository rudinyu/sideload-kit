#!/usr/bin/env python3
"""Launcher: python3 -I slk-cli.py <cmd> ...   (works with -I because it fixes sys.path itself)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slk.__main__ import main
main()
