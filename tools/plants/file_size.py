# SPDX-License-Identifier: Apache-2.0
"""Plants for --file-size (HL-17.17). Run: python3 tools/plant.py tools/plants/file_size.py"""

ARGS = ["tests/test_file_size.py"]

LIMITS, CLI = "src/hlyn/limits.py", "src/hlyn/cli.py"
PAST = "test_a_write_past_the_size_fails_with_efbig_and_stops_at_it"
ROW = "test_the_record_says_the_size[given1-row1]"

PLANTS = [
    {"name": "SIGXFSZ left as it was", "file": LIMITS,
     "old": "            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n",
     "new": "            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)\n", "expect": [PAST]},
    {"name": "no limit set", "file": LIMITS,
     "old": "            resource.setrlimit(resource.RLIMIT_FSIZE, (self.file_size, self.file_size))\n",
     "new": "", "expect": [PAST]},
    {"name": "never applied", "file": CLI,
     "old": "                    chosen.apply()  # in the command",
     "new": "                    pass  # in the command", "expect": [PAST]},
    {"name": "not in the record", "file": LIMITS,
     "old": "        if self.file_size is not None:\n            rows.append(",
     "new": "        if False:\n            rows.append(", "expect": [ROW]},
]
