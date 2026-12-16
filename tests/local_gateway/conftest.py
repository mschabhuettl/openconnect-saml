"""Only collected inside the container of the test gateway."""

import os

collect_ignore_glob = [] if os.path.exists("/usr/sbin/ocserv") and os.getuid() == 0 else ["*"]
