#!/usr/bin/env pythonw
# Double-click this to open the control panel with no console window.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stack

stack.run_ui()
