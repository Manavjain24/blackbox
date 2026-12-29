"""The only way anything in this half reads the database, and it can only read.

The account it logs in with has no write permission at all, its sessions are
read-only, and every statement is time limited. This class adds two more habits:
one statement at a time, and the transaction is closed after every read.
"""
import os
import psycopg
from psycopg.rows import dict_row

class Reader:
    """A read-only connection that returns rows as dictionaries."""

    def __init__(self, url=None):
        """Connect with the given URL, or DB_URL, and refuse writes on the client side too."""
        self.db = psycopg.connect(url or os.environ["DB_URL"], row_factory=dict_row)
        self.db.read_only = True

    def rows(self, sql, params=()):
        """Run one read and return a list of dictionaries."""
        try:
            with self.db.cursor() as cursor:
                # prepare=True makes the server refuse anything with a second
                # statement hidden in it, such as "SELECT 1; DROP TABLE ops.logs".
                cursor.execute(sql, params, prepare=True)
                return cursor.fetchall()
        finally:
            self.db.rollback()   # never hold a transaction, not even a read one
