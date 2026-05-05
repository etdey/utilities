#!/usr/bin/env python3
"""
View Markdown File

Copyright (c) 2026 Eric Dey. All rights reserved.

This script allows you to view the contents of a Markdown (.md) file in the
terminal using the Python rich library piped into the less pager.

"""

import subprocess
import sys

try:
    from rich.console import Console
    from rich.markdown import Markdown
except ImportError:
    print("Missing the required 'rich' library.")
    print("You can install it using pip:")
    print("    pip install rich")
    exit(1)

# read from file name if provided, else STDIN
if len(sys.argv) > 1:
    input_fd = open(sys.argv[1], 'r', encoding='utf-8')
else:
    input_fd = sys.stdin

md = Markdown(input_fd.read())
cmd = ['less', '-R']
with subprocess.Popen(cmd, stdin=subprocess.PIPE) as proc:
    console = Console(force_terminal=True)
    with console.capture() as capture:
        console.print(md)
    try:
        assert(proc.stdin is not None)
        proc.stdin.write(capture.get().encode('utf-8'))
        proc.stdin.close()  # ensure less receives EOF
    except (BrokenPipeError, TypeError):
        # less closed the pipe early; safe to ignore
        pass
    proc.wait()
