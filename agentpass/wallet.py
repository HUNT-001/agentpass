"""Mock wallet on SQLite with Decimal money. Swap for Stripe/Razorpay test mode later; keep the interface."""
import datetime
import time
import uuid
from decimal import Decimal

from .money import parse_amount
from .store import Store


class MockWallet:
    def __init__(self, balance=Decimal("5000"), store: Store | None = None, clock=None, new_id=None):
        self.store = store or Store()
        self.clock = clock or time.time
        self.new_id = new_id or (lambda: uuid.uuid4().hex[:10])  # evals inject a seeded one for reproducibility
        if self.store.get_meta("wallet_balance") is None:
            self.store.set_meta("wallet_balance", str(Decimal(str(balance)).quantize(Decimal("0.01"))))

    @property
    def balance(self) -> Decimal:
        return Decimal(self.store.get_meta("wallet_balance"))

    def today(self) -> str:
        return datetime.date.fromtimestamp(self.clock()).isoformat()

    @property
    def ledger(self) -> list[dict]:
        rows = self.store.query("SELECT id, agent, payee, amount, memo, date, ts, balance_after FROM ledger ORDER BY seq")
        return [{"id": r[0], "agent": r[1], "to": r[2], "amount": Decimal(r[3]), "memo": r[4], "date": r[5],
                 "ts": r[6], "balance_after": Decimal(r[7])} for r in rows]

    def spent_today(self, agent: str) -> Decimal:
        rows = self.store.query("SELECT amount FROM ledger WHERE agent = ? AND date = ?", (agent, self.today()))
        return sum((Decimal(r[0]) for r in rows), Decimal("0"))

    def pay(self, agent: str, to: str, amount, memo: str = "") -> dict:
        amount = parse_amount(amount)  # defence in depth: never trust the caller
        with self.store.tx() as db:
            balance = Decimal(db.execute("SELECT v FROM meta WHERE k = 'wallet_balance'").fetchone()[0])
            if amount > balance:
                raise ValueError("insufficient funds")
            after = balance - amount
            seq = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger").fetchone()[0]
            tx = {"id": self.new_id(), "agent": agent, "to": to, "amount": amount, "memo": memo,
                  "date": self.today(), "balance_after": after}
            db.execute("INSERT INTO ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (tx["id"], seq, agent, to, str(amount), memo, tx["date"], self.clock(), str(after)))
            db.execute("UPDATE meta SET v = ? WHERE k = 'wallet_balance'", (str(after),))
        return tx
