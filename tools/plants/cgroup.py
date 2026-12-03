# SPDX-License-Identifier: Apache-2.0
"""Plants for the cgroup tier (HL-17.25). Run where a user manager runs, as
an ordinary user (the owner check is root's to skip):
    tools/sdtest.sh --sh 'python3 tools/plant.py tools/plants/cgroup.py'"""

NEEDS = ("cgroup",)  # a user manager to make the run's cgroup (tools/sdtest.sh, GitHub's runner)

ARGS = ["tests/test_cgroup.py"]

CGROUP = "src/hlyn/cgroup.py"
HERE = "test_here_refuses_what_is_not_a_delegated_scope"
INSIDE = "test_inside_the_scope_the_group_is_the_users_own"
MANAGER = "test_without_a_user_manager_the_reason_is_said"
COUNTS = "test_a_scope_without_the_controllers_is_not_the_tier[controllers0-want0]"

PLANTS = [
    {"name": "any group taken for a scope", "file": CGROUP,
     "old": "    if not path.endswith(\".scope\"):\n", "new": "    if False:\n", "expect": [HERE]},
    {"name": "a scope not checked to be the user's", "file": CGROUP,
     "old": "    if owner != os.getuid() or not os.access(folder, os.W_OK):\n", "new": "    if False:\n",
     # INSIDE's twin reaches the owner check only where the test's own process
     # sits in a scope that isn't the user's (`docker exec` in /init.scope, the
     # systemd bed); on GitHub's runner it is in no scope, refused before it.
     "expect": [HERE], "may": [INSIDE]},
    {"name": "any file taken for the user manager", "file": CGROUP,
     "old": "        return stat.S_ISSOCK(os.stat(path).st_mode)\n",  # `_socket`, which manager() asks
     "new": "        return os.path.exists(path)\n",
     "expect": [MANAGER]},
    {"name": "the controllers asked for trusted", "file": CGROUP,
     "old": ("    missing = [name for name in wanted if not isinstance(controllers, list) "
             "or name not in controllers]\n"),
     "new": "    missing = []\n",
     "expect": [COUNTS]},
]
