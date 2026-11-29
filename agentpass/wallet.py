"""Mock wallet. Swap for Stripe/Razorpay test mode later; keep the same interface."""
import datetime
import uuid


class MockWallet:
    def __init__(self, balance: float = 5000.0):
        self.balance = balance
        self.ledger: list[dict] = []

    def spent_today(self, agent: str) -> float:
        today = datetime.date.today().isoformat()
        return sum(t["amount"] for t in self.ledger if t["agent"] == agent and t["date"] == today)

    def pay(self, agent: str, to: str, amount: float, memo: str = "") -> dict:
        if amount <= 0:
            raise ValueError("amount must be positive")
        if amount > self.balance:
            raise ValueError("insufficient funds")
        self.balance -= amount
        tx = {"id": uuid.uuid4().hex[:10], "agent": agent, "to": to, "amount": amount, "memo": memo,
              "date": datetime.date.today().isoformat(), "balance_after": self.balance}
        self.ledger.append(tx)
        return tx
