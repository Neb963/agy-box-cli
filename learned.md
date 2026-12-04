# Lessons learned

Record concrete mistakes, blockers, and unexpected events with their cause and reusable correction. Distill these lessons for future projects after completion. Do not duplicate the task queue or invent lessons before they occur.

- Invoke repository test drivers as modules from the checkout root (`python3 -m scripts.fast_checks`), not by a script path that makes the script directory `sys.path[0]`. CI run 5 caught the resulting missing application import.
