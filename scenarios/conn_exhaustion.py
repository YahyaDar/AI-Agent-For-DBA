import contextlib
import time

from .common import connect, kill_scenario_sessions


def inject(duration=120, count=20):
    conns = []
    try:
        for _ in range(count):
            c = connect(autocommit=True, app="scenario_idle_conn")
            c.execute("SELECT 1")
            conns.append(c)
        print(f"Opened {len(conns)} idle connections (app=scenario_idle_conn) for {duration}s. Ctrl-C to release.")
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        for c in conns:
            with contextlib.suppress(Exception):
                c.close()


def cleanup():
    kill_scenario_sessions()
