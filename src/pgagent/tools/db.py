from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from pgagent.config import settings


def ro_conn() -> psycopg.Connection:
    """Read-only connection as agent_ro. Can't write: the role has no write privileges."""
    return psycopg.connect(settings.ro_dsn, autocommit=True, row_factory=dict_row,
                           application_name="pgagent_ro")


def store_conn() -> psycopg.Connection:
    """Store connection as agent_store to appdb audit store."""
    return psycopg.connect(settings.store_dsn, autocommit=True, row_factory=dict_row,
                           application_name="pgagent_store")


@contextmanager
def use_ro(ro=None):
    """Yield an injected read-only connection or open a scoped ro_conn()."""
    if ro is not None:
        yield ro
    else:
        with ro_conn() as c:
            yield c


@contextmanager
def use_store(store=None):
    """Yield an injected store connection or open a scoped store_conn()."""
    if store is not None:
        yield store
    else:
        with store_conn() as c:
            yield c
