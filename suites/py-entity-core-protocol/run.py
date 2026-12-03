"""py-entity-core-protocol — an independent suite for CHECK-SET-ENTITY-CORE-PROTOCOL.md, the core profile.

    run.py -addr HOST:PORT -channel plain -profile core -posture UP.diag -out STEM
           [-items ID,ID,...] [-section 3.2] [-list-items]

Exit: 0 every result PASS or not-applicable · 1 any other result · 2 could not run (docs/DESIGN-THE-SUITE-CONTRACT.md §1).
"""

import sys

from ecp.runner import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
