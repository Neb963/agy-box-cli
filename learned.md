# Lessons learned

Record concrete mistakes, blockers, and unexpected events with their cause and reusable correction. Distill these lessons for future projects after completion. Do not duplicate the task queue or invent lessons before they occur.

- Invoke repository test drivers as modules from the checkout root (`python3 -m scripts.fast_checks`), not by a script path that makes the script directory `sys.path[0]`. CI run 5 caught the resulting missing application import.

- Fedora Cloud 43-1.6 may have `/` root:root mode 0775 (legacy run 46919224302 and new V failure 47245184230). Treat GID 0 as trusted system authority for `/` only when there is no extended access ACL (group bits can represent an ACL mask); no group/world-writable managed directories or other ancestors, no box GID 0. Do not chmod the host or weaken SELinux. Exercise actual installed operations in a booted guest, not only container tests.
