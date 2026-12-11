"""Allow ``python -m cbom_diff``."""

import sys

from .cli import main

sys.exit(main())
