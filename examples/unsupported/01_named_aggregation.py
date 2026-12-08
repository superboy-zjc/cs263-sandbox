# Harmless, but outside the reviewed part of pandas: named aggregation
# passes column names where the sandbox expects a reducer name. The
# explanation names the call; benign/03_orders_by_region.py is the rewrite.
# Run with: --library pandas --read-dir data=...
import pandas as pd


orders = pd.read_csv("data/orders.csv")
by_region = orders.groupby("region").agg(
    orders=("order_id", "count"), revenue=("revenue", "sum")
)
print(by_region.to_string())
