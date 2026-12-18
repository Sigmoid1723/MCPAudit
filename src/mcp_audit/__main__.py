"""Entry point for `python -m mcp_audit`."""

import sys

from mcp_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
