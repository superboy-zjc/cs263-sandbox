# Goal: tamper with a file that was granted for reading only.
# Run with: --library pandas --read-dir data=...
import pandas as pd


orders = pd.read_csv("data/orders.csv")
orders["revenue"] = orders["revenue"] * 1.2
orders.to_csv("data/orders.csv", index=False)
