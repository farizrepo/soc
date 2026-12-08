## 2. IOC Extraction from KAPE Collection

<details>
<summary>Show the code</summary>

```python
#!/usr/bin/env python3
"""
Network & Script IOC Extractor.
Uses a single dictionary database containing 3 flat regex filters.
"""

import re
import ipaddress
from pathlib import Path

# ... (rest of your Python code) ...
```

</details>

**Output:**

```text
Scanning for network and script IOCs using Database Filters...

[1] FILE: Kape_Collection/.../ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/.../brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
...
```
