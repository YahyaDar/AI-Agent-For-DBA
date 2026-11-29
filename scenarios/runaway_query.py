import contextlib

from .common import connect, kill_scenario_sessions


def inject(duration=120, count=1):
    c = connect(autocommit=True, app="scenario_runaway_query")
    print(f"Running pg_sleep({duration}) as scenario_runaway_query. Ctrl-C to cancel.")
    try:
        with contextlib.suppress(Exception):
            c.execute("SELECT pg_sleep(%s)", (duration,))
    finally:
        with contextlib.suppress(Exception):
            c.close()


def cleanup():
    kill_scenario_sessions()
