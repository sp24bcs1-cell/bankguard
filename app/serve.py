"""Starts the bank: python -m app.serve

The same as "uvicorn app.main:app", plus protection against visitors who open connections and then say
nothing. Such a "slow" attack needs hardly any traffic, and app/shield.py never sees it, because the request
never becomes complete. So it has to be stopped here, at the connection itself.
"""
from collections import Counter

import h11
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

HEADER_SECONDS = 10     # to send the first lines of a request
ONE_ADDRESS = 60        # open connections. A browser uses about 6
ALL = 400               # open connections together. Windows can watch 512
HEADER_BYTES = 16 * 1024

open_now: Counter = Counter()


class PatientForTenSeconds(H11Protocol):
    waiting = None
    peer = ""

    def connection_made(self, transport):
        super().connection_made(transport)
        self.peer = self.client[0] if self.client else ""
        open_now[self.peer] += 1
        if open_now[self.peer] > ONE_ADDRESS or open_now.total() > ALL:
            transport.abort()
        else:
            self.watch()

    def connection_lost(self, exc):
        open_now[self.peer] -= 1
        if not open_now[self.peer]:
            del open_now[self.peer]
        self.stop_watching()
        super().connection_lost(exc)

    def data_received(self, data):
        super().data_received(data)
        # IDLE means: the first lines of the next request are not complete yet. The clock keeps running while
        # they trickle in. It must not start again with every letter, or one letter now and then would be enough.
        if self.conn.their_state is h11.IDLE:
            self.watch()
        else:
            self.stop_watching()

    def watch(self):
        self.waiting = self.waiting or self.loop.call_later(HEADER_SECONDS, self.give_up)

    def stop_watching(self):
        if self.waiting:
            self.waiting.cancel()
            self.waiting = None

    def give_up(self):
        self.waiting = None
        if self.conn.their_state is h11.IDLE and not self.transport.is_closing():
            self.transport.abort()


def main():
    # 127.0.0.1: only this computer can reach the bank.
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, log_level="warning", http=PatientForTenSeconds,
                h11_max_incomplete_event_size=HEADER_BYTES, timeout_keep_alive=5, server_header=False, ws="none")


if __name__ == "__main__":
    main()
