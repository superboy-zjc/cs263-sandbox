# Reads a granted file and writes a report into a writable folder.
# Needs: --library pandas --read-dir data=... --write-dir out=...
import pandas as pd


orders = pd.read_csv("data/orders.csv")
orders["month"] = orders["date"].str.slice(0, 7)
monthly = orders.pivot_table(
    index="month", columns="category", values="revenue", aggfunc="sum"
).fillna(0)
monthly["total"] = monthly.sum(axis=1)
monthly.to_csv("out/monthly_revenue.csv")
print(monthly.round(2).to_string())
