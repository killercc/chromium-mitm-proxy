"""Use the proxy as GN's root, including when called by Chromium's license tool."""

import os
import sys

gn = "buildtools/linux64/gn"
os.execv(gn, [gn, *sys.argv[1:], "--root-target=//net/tools/cmitm",
              "--root-pattern=//net/tools/cmitm:*", "--threads=2"])
